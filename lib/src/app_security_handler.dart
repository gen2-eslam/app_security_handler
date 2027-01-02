import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';

import 'access_risk.dart';
import 'call_state.dart';
import 'certificate_pinning.dart';
import 'current_status_monitor.dart';
import 'deep_link_policy.dart';
import 'dev_mode_status.dart';
import 'malware_scan.dart';
import 'memory_integrity.dart';
import 'passcode_status.dart';
import 'platform/method_channel_security.dart';
import 'platform/security_platform.dart';
import 'request_decision.dart';
import 'screen_protection.dart';
import 'screen_protections.dart';
import 'screen_recording_status.dart';
import 'screenshot_event.dart';
import 'screenshot_monitor.dart';
import 'security_callbacks.dart';
import 'security_config.dart';
import 'security_event.dart';
import 'security_mode.dart';
import 'security_monitoring.dart';
import 'security_reporter.dart';
import 'security_threat.dart';
import 'sensitive_clipboard.dart';
import 'server_verification.dart';
import 'status_monitor.dart';
import 'threat_checker.dart';
import 'vpn_status.dart';
import 'web_view_policy.dart';

/// The entry point of the package.
class AppSecurityHandler {
  @visibleForTesting
  AppSecurityHandler.withPlatform(this._platform);

  static final AppSecurityHandler instance = AppSecurityHandler.withPlatform(
    MethodChannelSecurity(),
  );

  final SecurityPlatform _platform;
  late final _vpnMonitor = StatusMonitor<VpnStatus>(
    check: _platform.checkVpn,
    nativeEvents: () => _platform.onVpnChanged,
  );
  late final _passcodeMonitor = StatusMonitor<PasscodeStatus>(
    check: _platform.checkPasscode,
  );
  late final _devModeMonitor = StatusMonitor<DevModeStatus>(
    check: _platform.checkDevMode,
  );
  late final _screenshotMonitor = ScreenshotMonitor(_platform);
  late final _screenRecordingMonitor = CurrentStatusMonitor(
    () => _platform.onScreenRecording,
  );
  late final _callMonitor = CurrentStatusMonitor(
    () => _platform.onOngoingCall,
    asCurrent: (last) => last == CallState.started ? CallState.ongoing : last,
  );
  late final _threats = ThreatChecker(_platform);
  late final _clipboard = SensitiveClipboard(_platform);
  late final _protections = ScreenProtections(_platform);
  final _configured = StreamController<void>.broadcast();
  final _rejected = StreamController<RequestDecision>.broadcast();
  final _phase = ValueNotifier(SecurityPhase.stopped);
  SecurityCallbacks? _callbacks;
  SecurityMonitoring? _monitoring;
  List<String> _problems = const [];

  /// Describes your app, starts the checks and calls [callbacks] with what they
  /// find. This is all that most apps need:
  ///
  /// ```dart
  /// await AppSecurityHandler.instance.initialize(
  ///   config: SecurityConfig(androidPackageName: 'com.example.app'),
  ///   callbacks: SecurityCallbacks(onRootDetected: (event) => signOut()),
  /// );
  /// ```
  ///
  /// When it completes, monitoring runs, but the first checks are usually not done
  /// and nothing is known about the device. Wait for
  /// [SecurityInitialization.initialChecks], or use
  /// [SecurityCallbacks.onInitialChecksCompleted].
  ///
  /// It runs the checks in [SecurityConfig.threats]. If that is not set, it runs
  /// [SecurityThreat.standard] and each threat that has a callback of its own.
  ///
  /// You can call it again, for example with another configuration. It then starts
  /// over: the new callbacks get what is found now, also if the old ones knew it.
  /// If two calls run at the same time, the last one counts.
  Future<SecurityInitialization> initialize({
    required SecurityConfig config,
    required SecurityCallbacks callbacks,
  }) async {
    final before = _monitoring;
    _monitoring = null;
    _callbacks = callbacks;
    configure(config);
    // Before the old one ends, so that the checks they share go on.
    final started = startMonitoring();
    await before?.stop();
    return started;
  }

  /// Calls [callbacks] from now on, in place of the ones before. If monitoring runs,
  /// they first get every result that is there.
  ///
  /// [initialize] does this for you. Use it with [configure] and [startMonitoring]
  /// if these belong to different parts of your app.
  void attachListener(SecurityCallbacks callbacks) {
    _callbacks = callbacks;
    _monitoring?.attach(callbacks);
  }

  /// Calls nothing any more. Monitoring goes on until [stopMonitoring].
  void detachListener() {
    _callbacks = null;
    _monitoring?.attach(null);
  }

  /// Starts the checks for the callbacks, with the values given to [configure]. It
  /// changes nothing if they run already.
  SecurityInitialization startMonitoring() {
    var monitoring = _monitoring;
    if (monitoring == null) {
      monitoring = SecurityMonitoring(
        eventsOf: _eventsOf,
        threats: _followed,
        callbacks: _callbacks,
        scan: _startScan,
        rejected: onRejectedRequest,
        risks: onAccessRisk,
        risk: () => accessRisk,
        onDone: () => _phase.value = SecurityPhase.monitoring,
      );
      _monitoring = monitoring;
      _phase.value = SecurityPhase.checking;
      monitoring.start();
    }
    return SecurityInitialization(
      initialChecks: monitoring.initialChecks,
      problems: [..._problems, ..._silentCallbacks()],
    );
  }

  /// Stops the checks for the callbacks, and calls none of them any more. Streams,
  /// `SecurityGate` and reports have their own listeners and go on.
  Future<void> stopMonitoring() async {
    final monitoring = _monitoring;
    _monitoring = null;
    _phase.value = SecurityPhase.stopped;
    await monitoring?.stop();
  }

  /// Checks again now everything that someone listens to. Only what changed is
  /// reported. For an answer that you can wait for, use [checkThreat].
  void refresh() {
    _threats.recheck();
    _vpnMonitor.refresh();
    _passcodeMonitor.refresh();
    _devModeMonitor.refresh();
  }

  /// Checks a link with [policy], and reports a rejected one to [onRejectedRequest]
  /// and [SecurityCallbacks.onUnsafeDeepLink].
  ///
  /// Call it before your app uses a link: the package does not see links by itself. Use
  /// [validateDeepLinkText] if you can get the link as text.
  RequestDecision validateDeepLink(
    Uri link, {
    required DeepLinkPolicy policy,
  }) => _report(policy.check(link));

  /// The same for a link as Android or iOS delivered it. It sees more, because a [Uri]
  /// has already repaired the link. See [DeepLinkPolicy.check].
  RequestDecision validateDeepLinkText(
    String link, {
    required DeepLinkPolicy policy,
  }) => _report(policy.checkText(link));

  /// Checks the address of a page before your web view opens it, and reports a rejected
  /// one. Call it from the web view's own callback.
  RequestDecision validateWebViewNavigation(
    Uri url, {
    required WebViewPolicy policy,
  }) => _report(policy.checkNavigation(url));

  /// The same for a web view that gives the address as text. Prefer it.
  RequestDecision validateWebViewNavigationText(
    String url, {
    required WebViewPolicy policy,
  }) => _report(policy.checkNavigationText(url));

  /// Checks a message from a web page, and reports a rejected one. Take [origin] and
  /// [isMainFrame] from the web view and never from the message. See
  /// [WebViewPolicy.checkMessage].
  RequestDecision validateWebViewMessage(
    String message, {
    required Uri? origin,
    required bool? isMainFrame,
    required WebViewPolicy policy,
  }) => _report(
    policy.checkMessage(message, origin: origin, isMainFrame: isMainFrame),
  );

  RequestDecision _report(RequestDecision decision) {
    if (!decision.isAllowed) _rejected.add(decision);
    return decision;
  }

  /// Emits each request from outside that a policy of your app rejected, in Dart or
  /// in your own native code.
  ///
  /// It only knows what your app gives to a policy: nothing is intercepted. This is a
  /// broadcast stream.
  late final Stream<RequestDecision> onRejectedRequest = Stream.multi((
    controller,
  ) {
    final subscriptions = [
      _rejected.stream.listen(controller.addSync),
      _platform.onRejectedRequest.listen(
        controller.addSync,
        onError: controller.addErrorSync,
      ),
    ];
    controller.onCancel = () =>
        Future.wait([for (final each in subscriptions) each.cancel()]);
  }, isBroadcast: true);

  /// How far the monitoring for the callbacks is. It is not a security verdict.
  ValueListenable<SecurityPhase> get phase => _phase;

  Set<SecurityThreat> _followed() => {
    ..._threats.enabled,
    if (!_threats.hasOwnChoice) ...?_callbacks?.threats,
  };

  Future<MalwareScan>? _startScan() {
    final rules = _threats.malwareRules;
    return rules == null || defaultTargetPlatform != TargetPlatform.android
        ? null
        : scanForMalware(rules);
  }

  /// Callbacks that can never be called.
  List<String> _silentCallbacks() => [
    for (final threat
        in _callbacks?.threats.difference(_followed()) ?? <SecurityThreat>{})
      'There is a callback for ${threat.name}, but SecurityConfig.threats does '
          'not have it',
    if (_callbacks?.onMalwareDetected != null && _threats.malwareRules == null)
      'onMalwareDetected needs SecurityConfig.malwareRules',
    if ((_callbacks?.hasRiskCallback ?? false) && !_threats.hasServer)
      'onDeviceControlRisk and the other risk callbacks need '
          'SecurityConfig.serverVerification',
  ];

  /// Checks once whether a VPN is running.
  ///
  /// The answer is a risk signal, not proof: many people use a VPN for good
  /// reasons, and a VPN on the router cannot be seen from the device.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<VpnStatus> checkVpn() => _platform.checkVpn();

  /// Emits the current status to the first listener, then every change.
  ///
  /// It also checks again each time the app returns from the background, so a
  /// VPN turned on while the app was away is reported. The same status is never
  /// emitted twice in a row.
  ///
  /// This is a broadcast stream, so a listener that joins later only gets the
  /// next change. Call [checkVpn] for the current status. Monitoring
  /// stops when the last listener cancels.
  Stream<VpnStatus> get onVpnChanged => _vpnMonitor.stream;

  /// Checks once whether the device has a passcode, PIN, pattern or password.
  ///
  /// It never asks the user to authenticate.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<PasscodeStatus> checkPasscode() => _platform.checkPasscode();

  /// Emits the current passcode status to the first listener, then every
  /// change.
  ///
  /// Optional: nothing is checked until you listen. Android and iOS do not
  /// announce passcode changes, so it checks again each time the app returns
  /// from the background. The same status is never emitted twice in a row.
  ///
  /// This is a broadcast stream, so a listener that joins later only gets the
  /// next change. Call [checkPasscode] for the current status.
  Stream<PasscodeStatus> get onPasscode => _passcodeMonitor.stream;

  /// Checks once whether the developer options are on.
  ///
  /// It works on Android. iOS has no public API for its Developer Mode, so the
  /// answer there is always [DevModeStatus.unknown].
  ///
  /// The answer is a risk signal, not proof: developers use their own phones
  /// too.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<DevModeStatus> checkDevMode() => _platform.checkDevMode();

  /// Emits the current developer mode status to the first listener, then every
  /// change.
  ///
  /// Optional: nothing is checked until you listen. It checks again each time
  /// the app returns from the background, because the user has to open the
  /// system settings to change it. The same status is never emitted twice in a
  /// row. On iOS it emits [DevModeStatus.unknown] once.
  ///
  /// This is a broadcast stream, so a listener that joins later only gets the
  /// next change. Call [checkDevMode] for the current status.
  Stream<DevModeStatus> get onDevMode => _devModeMonitor.stream;

  /// Emits [ScreenshotEvent.taken] each time the user takes a screenshot of the
  /// app.
  ///
  /// It works on iOS and on Android 14 or later. Older Android versions emit
  /// [ScreenshotEvent.unsupported] once to every listener, so do not take
  /// silence there to mean that nothing was captured.
  ///
  /// The event arrives after the screenshot exists and does not include the
  /// image. Android only reports screenshots taken with the hardware buttons,
  /// and tells the user that the app detected it. Nothing is watched until you
  /// listen.
  ///
  /// The stream emits an error if Android refuses to report screenshots.
  Stream<ScreenshotEvent> get onScreenshot => _screenshotMonitor.stream;

  /// Blocks screenshots and screen recording of the app, or allows them again.
  ///
  /// It works on every Android version. iOS has no public API for it, so by
  /// default nothing is blocked there and the result is false.
  ///
  /// Set [iosSecureField] to block on iOS too, by drawing the app inside a
  /// secure text field, which iOS leaves out of captures. The user still sees
  /// the app. Apple does not document this use: an iOS update can stop it
  /// without an error, and App Review could object. Test it on each new iOS
  /// version. It has no effect on Android.
  ///
  /// Returns whether the block is supported and, on iOS, whether it is in place
  /// now. The setting covers the whole Flutter activity or window and lasts
  /// until you change it. For one page, `SensitivePage` turns this and the other
  /// protections on and off for you.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<bool> setScreenshotBlocking({
    required bool enabled,
    bool iosSecureField = false,
  }) async {
    final skipsIos = enabled && !iosSecureField;
    if (skipsIos) _protections.release(ScreenProtection.iosScreenshots);
    final answers = await Future.wait([
      _protections.set(ScreenProtection.screenshots, enabled: enabled),
      if (!skipsIos)
        _protections.set(ScreenProtection.iosScreenshots, enabled: enabled),
    ]);
    return answers.contains(true);
  }

  /// Emits whether the app is being recorded: the current status to every new
  /// listener, then each change.
  ///
  /// It works on iOS and on Android 15 or later. Older Android versions emit
  /// [ScreenRecordingStatus.unsupported], so do not take silence there to mean
  /// that nothing is recorded.
  ///
  /// iOS reports every capture of the screen, including mirroring such as
  /// AirPlay. Android reports whether this app is visible in the recording.
  /// Nothing is watched until you listen.
  ///
  /// This only reports. To hide the content, use [setScreenshotBlocking] on
  /// Android and [setScreenRecordingCover] on iOS.
  ///
  /// The stream emits an error if Android refuses to report recordings.
  Stream<ScreenRecordingStatus> get onScreenRecording =>
      _screenRecordingMonitor.stream;

  /// Covers the app with a black window on iOS while the screen is recorded or
  /// mirrored, or stops doing so.
  ///
  /// Returns true on iOS and false on Android, where [setScreenshotBlocking]
  /// already makes recordings black.
  ///
  /// The cover closes the keyboard when it appears.
  ///
  /// The user sees the black window too, until the recording stops. The first
  /// moment of a recording can still show the content, and screenshots are not
  /// blocked. It works without listening to [onScreenRecording], and lasts
  /// until you change it, so turn it off when the user leaves the sensitive
  /// screen.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<bool> setScreenRecordingCover({required bool enabled}) =>
      _protections.set(ScreenProtection.screenRecording, enabled: enabled);

  /// Tells the package what your app should look like and what to check.
  ///
  /// Call it once in `main`, before `runApp`. If you call it later, everything that
  /// is running uses the new values from then on, but until then it ran with the
  /// old ones. In debug builds, a check that misses its values says so in the
  /// console.
  void configure(SecurityConfig config) {
    _threats.config = config;
    _protections.isAllowed = config.mode == SecurityMode.production;
    _problems = config.problems;
    if (kDebugMode) {
      for (final problem in config.mistakes) {
        debugPrint('app_security_handler: $problem.');
      }
    }
    _monitoring?.follow();
    _configured.add(null);
  }

  /// The mode given to [configure], for example to show testers what they have.
  SecurityMode get mode => _threats.mode;

  /// Emits after every [configure].
  @internal
  Stream<void> get onConfigured => _configured.stream;

  @internal
  void warnIfNotConfigured(SecurityThreat threat) =>
      _threats.warnIfNotConfigured(threat);

  /// Turns [wanted] on until [page] asks for something else. For `SensitivePage`.
  @internal
  void holdProtections(Object page, Set<ScreenProtection> wanted) =>
      _protections.hold(page, wanted);

  /// Checks once for one [threat].
  ///
  /// The answer is a risk signal, not proof: someone who controls the device can
  /// hide from it. A check that this platform does not have is
  /// [ThreatState.unknown]. So are [SecurityThreat.screenshot],
  /// [SecurityThreat.screenRecording] and [SecurityThreat.ongoingCall], which
  /// only [onThreat] and [onSecurityEvent] can report.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<ThreatStatus> checkThreat(SecurityThreat threat) => _check(threat);

  /// What the newest verdict of your server said about other Android apps, such as
  /// one that could control the device. It needs `serverVerification`.
  ///
  /// No check, policy or gate uses it. See `doc/app_access_risk.md`.
  AccessRiskReport get accessRisk => _threats.accessRisk;

  /// Every change of [accessRisk] that an answer of your server causes. A new
  /// configuration resets it without an event. Listening does not ask your server: a check that
  /// it decides does, such as [SecurityThreat.appIntegrity], or [checkAccessRisk].
  Stream<AccessRiskReport> get onAccessRisk => _threats.onAccessRisk;

  /// Asks your server now, for example before a payment. This costs one request to
  /// Google. Look at [AccessRiskReport.isCurrent]: if it fails, you get the old one.
  Future<AccessRiskReport> checkAccessRisk() => _threats.checkAccessRisk();

  /// Checks once whether the app's own code was changed in memory.
  ///
  /// The same check as [SecurityThreat.memoryTampering], with types. It reads only
  /// this app's memory, changes nothing, and never returns what the memory has. It can
  /// use a scan of the last second. It works without `configure`.
  ///
  /// It cannot see that someone only reads the memory, and someone who controls the
  /// device can hide from it.
  Future<MemoryIntegrityReport> checkMemoryIntegrity() async =>
      MemoryIntegrityReport.of(
        await checkThreat(SecurityThreat.memoryTampering),
      );

  Future<ThreatStatus> _check(
    SecurityThreat threat, {
    bool canReuse = false,
  }) async => switch (threat) {
    SecurityThreat.vpn => await ThreatChecker.limited(
      checkVpn().then((status) => _now(VpnEvent(status))),
    ),
    SecurityThreat.passcodeNotSet => await ThreatChecker.limited(
      checkPasscode().then((status) => _now(PasscodeEvent(status))),
    ),
    SecurityThreat.devMode => await ThreatChecker.limited(
      checkDevMode().then((status) => _now(DevModeEvent(status))),
    ),
    _ when threat.onlyEvents => const ThreatStatus(
      ThreatState.unknown,
      details: ['onlyEvents'],
    ),
    _ => await _threats.check(threat, canReuse: canReuse),
  };

  static ThreatStatus _now(SecurityEvent event) =>
      event.threatStatus.at(DateTime.now());

  /// Checks once for every threat in `SecurityConfig.threats`, by default
  /// [SecurityThreat.standard]. It completes when all the checks have finished.
  ///
  /// Screenshots, screen recording and calls are left out, because they cannot be
  /// checked at any moment.
  Future<Map<SecurityThreat, ThreatStatus>> checkAllThreats() async {
    final threats = [
      for (final threat in _threats.enabled)
        if (!threat.onlyEvents) threat,
    ];
    final results = await Future.wait(
      threats.map((threat) => _check(threat, canReuse: true)),
    );
    return Map.fromIterables(threats, results);
  }

  /// Emits the current status of [threat] to the first listener, then every
  /// change.
  ///
  /// It checks again each time the app returns from the background. In between,
  /// some checks repeat every `SecurityConfig.recheckInterval`: call [checkThreat]
  /// before a sensitive action. The same status is never emitted twice in a row,
  /// except for [SecurityThreat.screenshot].
  ///
  /// This is a broadcast stream, so a listener that joins later only gets the
  /// next change.
  Stream<ThreatStatus> onThreat(SecurityThreat threat) => switch (threat) {
    SecurityThreat.vpn => onVpnChanged.map((s) => VpnEvent(s).threatStatus),
    SecurityThreat.passcodeNotSet => onPasscode.map(
      (s) => PasscodeEvent(s).threatStatus,
    ),
    SecurityThreat.devMode => onDevMode.map(
      (s) => DevModeEvent(s).threatStatus,
    ),
    _ when threat.onlyEvents => onThreatWithCurrent(threat),
    _ => _threats.monitor(threat).stream,
  };

  /// Like [onThreat], but a later listener also gets the current status.
  @internal
  Stream<ThreatStatus> onThreatWithCurrent(SecurityThreat threat) =>
      _eventsOf(threat).map((event) => event.threatStatus);

  /// The current result of [threat] for every listener, then each change.
  Stream<SecurityEvent> _eventsOf(SecurityThreat threat) => switch (threat) {
    SecurityThreat.vpn => _vpnMonitor.streamWithCurrent.map(VpnEvent.new),
    SecurityThreat.passcodeNotSet => _passcodeMonitor.streamWithCurrent.map(
      PasscodeEvent.new,
    ),
    SecurityThreat.devMode => _devModeMonitor.streamWithCurrent.map(
      DevModeEvent.new,
    ),
    SecurityThreat.screenshot => onScreenshot.map(ScreenshotTakenEvent.new),
    SecurityThreat.screenRecording => onScreenRecording.map(
      ScreenRecordingEvent.new,
    ),
    SecurityThreat.ongoingCall =>
      defaultTargetPlatform == TargetPlatform.android
          ? onOngoingCall.map(OngoingCallEvent.new)
          // iOS has no such check.
          : Stream.multi(
              (controller) => controller.add(
                ThreatEvent(
                  threat,
                  const ThreatStatus(
                    ThreatState.unknown,
                    details: ['notSupported'],
                  ),
                ),
              ),
              isBroadcast: true,
            ),
    _ =>
      _threats
          .monitor(threat)
          .streamWithCurrent
          .map((status) => ThreatEvent(threat, status)),
  };

  /// Emits the results of the checks in `SecurityConfig.threats` in one stream.
  /// What you leave out there does not run. By default it is
  /// [SecurityThreat.standard], which includes VPN, passcode, developer mode,
  /// screenshots, screen recording and calls.
  ///
  /// Every new listener gets the current results first, one by one as the checks
  /// finish, and then each change. The checks run again each time the app
  /// returns from the background. In between, some repeat every
  /// `SecurityConfig.recheckInterval`: call [checkThreat] before a sensitive
  /// action.
  ///
  /// With [SecurityThreat.screenshot], Android 14 and later tell the user about
  /// each screenshot that the app detected it.
  ///
  /// A check that fails emits an error, and the others go on. Pass `onError`, or
  /// it is an uncaught error. Everything stops when the last listener cancels.
  late final Stream<SecurityEvent> onSecurityEvent = Stream.multi((controller) {
    final subscriptions = <SecurityThreat, StreamSubscription<SecurityEvent>>{};
    void follow() {
      final enabled = _threats.enabled;
      subscriptions.removeWhere((threat, subscription) {
        if (enabled.contains(threat)) return false;
        unawaited(subscription.cancel());
        return true;
      });
      for (final threat in enabled) {
        subscriptions[threat] ??= _eventsOf(threat)
            .listen(controller.add, onError: controller.addError);
      }
    }

    follow();
    final configured = onConfigured.listen((_) => follow());
    controller.onCancel = () => Future.wait([
      configured.cancel(),
      for (final each in subscriptions.values) each.cancel(),
    ]);
  }, isBroadcast: true);

  /// Sends the results of the checks to your server until you call
  /// [SecurityReporting.stop].
  ///
  /// Optional: without it, nothing is sent. It listens to [onSecurityEvent], so
  /// call [configure] first. Only checks in `SecurityConfig.threats` are sent. By
  /// default these include calls, screenshots and VPN, so choose what your server
  /// needs.
  SecurityReporting startReporting(SecurityReporter reporter) =>
      SecurityReporting(onSecurityEvent, reporter);

  /// Gets a proof from Google or Apple that is bound to [request], for one sensitive
  /// action such as a payment.
  ///
  /// [request] is the exact text that you send to your server, and [challenge] is
  /// a random text from your server, of at least 16 characters, that it accepts
  /// once. The proof contains the SHA-256 hash of `challenge`, a dot, and the
  /// base64url SHA-256 hash of [request]. See `doc/server_verification.md` for
  /// what the server has to do.
  ///
  /// It proves that this app sent this request, not that the user wanted it. The
  /// proof is new each time, and no local check takes its place.
  ///
  /// It uses `SecurityConfig.serverVerification`, and throws a [StateError]
  /// without it. It throws an [ArgumentError] if [challenge] is too short, a
  /// `PlatformException` if there is no proof, and a [TimeoutException] if it
  /// takes too long. Decide yourself whether the action can go on then.
  Future<IntegrityProof> proveRequest(
    String request, {
    required String challenge,
  }) async => _threats.proveRequest(request, challenge: challenge);

  /// Accepts this device, this installation and the current fingerprints and
  /// faces from now on.
  ///
  /// [SecurityThreat.deviceBinding], [SecurityThreat.deviceIdChanged] and
  /// [SecurityThreat.biometricsChanged] stay detected until you call it. Do so
  /// after the user has signed in again.
  Future<void> trustCurrentDevice() => _platform.trustCurrentDevice();

  /// Compares the installed apps with [rules]. Android only.
  ///
  /// The package has no list of malware: you supply it. Check
  /// [MalwareScan.sawAllApps] before you trust an empty result.
  ///
  /// Throws an [UnsupportedError] on other platforms.
  Future<MalwareScan> scanForMalware(MalwareRules rules) =>
      _platform.scanForMalware(rules);

  /// The icon of an installed app as PNG, or null if Android does not show the
  /// app to yours. Android only.
  ///
  /// Throws an [UnsupportedError] on other platforms.
  Future<Uint8List?> appIcon(String packageName) =>
      _platform.appIcon(packageName);

  /// Emits when a phone or internet call starts, stops, or is already running
  /// when you start to listen. Android only.
  ///
  /// It needs no permission. It does not say who is calling. Nothing is watched
  /// until you listen. On other platforms it emits an [UnsupportedError].
  ///
  /// This is a broadcast stream. A later listener first gets the last state.
  Stream<CallState> get onOngoingCall => _callMonitor.stream;

  /// Hides the windows that other apps draw over yours, or allows them again.
  ///
  /// Returns whether they are hidden now. That needs Android 12, so it is false
  /// on older versions and on iOS, where apps cannot draw over each other.
  Future<bool> setOverlayBlocking({required bool enabled}) =>
      _protections.set(ScreenProtection.overlays, enabled: enabled);

  Future<bool> isOverlayBlocked() =>
      _platform.isProtected(ScreenProtection.overlays);

  /// Hides the app's content from accessibility services, which malware uses to
  /// read and control the screen, or shows it again.
  ///
  /// Android 14 and later still show it to services that call themselves
  /// accessibility tools, such as TalkBack. Older versions hide it from all
  /// services, so blind users cannot use the app meanwhile: turn it on only for
  /// sensitive screens.
  ///
  /// Returns whether it is hidden now. Always false on iOS.
  Future<bool> setScreenControlBlocking({required bool enabled}) =>
      _protections.set(ScreenProtection.screenControl, enabled: enabled);

  Future<bool> isScreenControlBlocked() =>
      _platform.isProtected(ScreenProtection.screenControl);

  /// Ignores touches that pass through a window of another app, or accepts them
  /// again.
  ///
  /// It works on every Android version, unlike [setOverlayBlocking]. The other
  /// window stays visible, and a window that only covers another part of the
  /// screen does not matter. Apps such as screen filters can make your app stop
  /// answering, so turn it on only for sensitive screens.
  ///
  /// Returns whether it is on now. Always false on iOS, where apps cannot draw
  /// over each other.
  Future<bool> setObscuredTouchBlocking({required bool enabled}) =>
      _protections.set(ScreenProtection.obscuredTouches, enabled: enabled);

  /// Extends the blocks that are on to the app's other native windows, such as
  /// dialogs and activities of other plugins, or stops doing so.
  ///
  /// It covers [setScreenshotBlocking], [setScreenControlBlocking] and
  /// [setObscuredTouchBlocking], which otherwise protect only the Flutter
  /// activity. Dialogs made with Flutter are inside it already. A window is
  /// protected just after it takes the focus, so it is open for a moment, and
  /// popups that never take the focus are not covered.
  ///
  /// Returns whether it is on now. That needs Android 10. Always false on iOS.
  Future<bool> setNativeWindowProtection({required bool enabled}) =>
      _protections.set(ScreenProtection.nativeWindows, enabled: enabled);

  /// Hides the app's content in the app switcher, or shows it again.
  ///
  /// On iOS a black window covers the app whenever it is not active. That also
  /// happens behind system dialogs, Control Center and Face ID. On Android 13
  /// and later the system leaves the picture out.
  ///
  /// Returns whether it is on now. It is false on older Android versions, where
  /// [setScreenshotBlocking] hides the picture too.
  Future<bool> setAppSwitcherCover({required bool enabled}) =>
      _protections.set(ScreenProtection.appSwitcher, enabled: enabled);

  /// Keeps the keyboards of other apps out of yours, which could read what the user
  /// types, or allows them again. iOS only.
  ///
  /// The user gets the keyboard of iOS instead. Some people need another one, for
  /// their language or because of a disability, so consider it only for sensitive
  /// screens. iOS already does this for a text field with `obscureText`.
  ///
  /// Blocking closes a keyboard that is open.
  ///
  /// Returns whether they are blocked now. Always false on Android, which does not
  /// let an app choose: use [SecurityThreat.untrustedKeyboard] there.
  Future<bool> setThirdPartyKeyboardBlocking({required bool enabled}) =>
      _protections.set(ScreenProtection.thirdPartyKeyboards, enabled: enabled);

  /// Copies [text], such as a password, and removes it again after
  /// [clearAfter].
  ///
  /// Android 13 and later hide it in the preview. iOS does not share it with the
  /// user's other devices, and removes it on time even if the app is closed. On
  /// Android the app has to be open for that, or it is removed when the user
  /// returns. Something else that was copied meanwhile is not removed. Keyboards
  /// can keep their own history.
  ///
  /// Throws an [ArgumentError] if [clearAfter] is not positive.
  Future<void> copySensitive(
    String text, {
    Duration clearAfter = const Duration(minutes: 1),
  }) => _clipboard.copy(text, clearAfter);

  /// Whether screenshots of the app are blocked now. See
  /// [setScreenshotBlocking].
  Future<bool> isScreenshotBlocked() async =>
      await _platform.isProtected(ScreenProtection.screenshots) ||
      await _platform.isProtected(ScreenProtection.iosScreenshots);

  /// Creates an [HttpClient] that checks the server before any request data is
  /// sent.
  ///
  /// Both checks are optional. Without them you get an ordinary [HttpClient].
  ///
  /// * [pins] checks the server's own key. It maps each host name to the base64
  ///   SHA-256 hashes of its accepted public keys. Use it when you control the
  ///   server's private key, and give each host a backup pin, or a key change
  ///   locks out every installed app.
  /// * [authorities] checks who issued the certificate, so the server's key can
  ///   change. It maps each host name to the root certificates to accept, as
  ///   PEM text that can hold several certificates. Use it when a CDN such as
  ///   Cloudflare manages the certificate, and include every authority the CDN
  ///   can use. It is weaker: any certificate those authorities issue for the
  ///   host is accepted.
  ///
  /// A host can be in either map. A host in both must pass both checks.
  ///
  /// With either map set, the client only connects over https to the listed
  /// hosts, and it does not use a proxy. Blocked requests fail with a
  /// `HandshakeException`, or its subclass `CertificatePinningException` when
  /// the reason is not the certificate chain. Do not replace the
  /// `connectionFactory` of the returned client, because that removes the
  /// checks.
  ///
  /// Pass a [context] to trust a private certificate authority. It cannot be
  /// combined with [authorities].
  ///
  /// Throws an [ArgumentError] if a map is empty or contains an invalid value.
  static HttpClient pinnedHttpClient({
    Map<String, Set<String>>? pins,
    Map<String, String>? authorities,
    SecurityContext? context,
  }) => createPinnedHttpClient(
    pins: pins,
    authorities: authorities,
    context: context,
  );
}
