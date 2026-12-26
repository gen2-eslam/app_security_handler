import 'dart:io';

import 'package:flutter/foundation.dart';

import 'call_state.dart';
import 'certificate_pinning.dart';
import 'dev_mode_status.dart';
import 'malware_scan.dart';
import 'passcode_status.dart';
import 'platform/method_channel_security.dart';
import 'platform/security_platform.dart';
import 'screen_recording_monitor.dart';
import 'screen_recording_status.dart';
import 'screenshot_event.dart';
import 'screenshot_monitor.dart';
import 'security_config.dart';
import 'security_event.dart';
import 'security_reporter.dart';
import 'security_threat.dart';
import 'sensitive_clipboard.dart';
import 'status_monitor.dart';
import 'threat_checker.dart';
import 'vpn_status.dart';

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
  late final _screenRecordingMonitor = ScreenRecordingMonitor(_platform);
  late final _threats = ThreatChecker(_platform);
  late final _clipboard = SensitiveClipboard(_platform);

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
  /// until you change it, so turn it off when the user leaves the sensitive
  /// screen.
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<bool> setScreenshotBlocking({
    required bool enabled,
    bool iosSecureField = false,
  }) =>
      _platform.setScreenshotBlocking(enabled, iosSecureField: iosSecureField);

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
      _platform.setScreenRecordingCover(enabled);

  /// Tells the checks what your app should look like.
  ///
  /// Call it before the first check. [SecurityThreat.appIntegrity] is unknown
  /// without it.
  void configure(SecurityConfig config) => _threats.config = config;

  /// Checks once for one [threat].
  ///
  /// The answer is a risk signal, not proof: someone who controls the device can
  /// hide from it. A check that this platform does not have is
  /// [ThreatState.unknown].
  ///
  /// Throws a `MissingPluginException` on platforms other than Android and iOS.
  Future<ThreatStatus> checkThreat(SecurityThreat threat) =>
      _threats.check(threat);

  /// Checks once for every threat in `SecurityConfig.threats`, by default
  /// [SecurityThreat.standard]. It completes when all the checks have finished.
  ///
  /// VPN, passcode, developer mode and screen capture have their own methods.
  Future<Map<SecurityThreat, ThreatStatus>> checkAllThreats() =>
      _threats.checkAll();

  /// Emits the current status of [threat] to the first listener, then every
  /// change.
  ///
  /// It checks again each time the app returns from the background. In between,
  /// some checks repeat every `SecurityConfig.recheckInterval`: call [checkThreat]
  /// before a sensitive action. The same status is never emitted twice in a row.
  ///
  /// This is a broadcast stream, so a listener that joins later only gets the
  /// next change.
  Stream<ThreatStatus> onThreat(SecurityThreat threat) =>
      _threats.monitor(threat).stream;

  /// Like [onThreat], but a later listener also gets the current status.
  @internal
  Stream<ThreatStatus> onThreatWithCurrent(SecurityThreat threat) =>
      _threats.monitor(threat).streamWithCurrent;

  /// Emits the results of all the checks in one stream: every threat in
  /// `SecurityConfig.threats`, VPN, passcode, developer mode, screenshots, screen recording and, on
  /// Android, calls.
  ///
  /// Every new listener gets the current results first, one by one as the checks
  /// finish, and then each change. The checks run again each time the app
  /// returns from the background. In between, some repeat every
  /// `SecurityConfig.recheckInterval`: call [checkThreat] before a sensitive
  /// action. Call [configure] before you listen.
  ///
  /// While someone listens, Android 14 and later tell the user about each
  /// screenshot that the app detected it.
  ///
  /// A check that fails emits an error, and the others go on. Pass `onError`, or
  /// it is an uncaught error. Everything stops when the last listener cancels.
  late final Stream<SecurityEvent> onSecurityEvent = Stream.multi((controller) {
    final sources = <Stream<SecurityEvent>>[
      for (final threat in _threats.enabled)
        _threats
            .monitor(threat)
            .streamWithCurrent
            .map((status) => ThreatEvent(threat, status)),
      _vpnMonitor.streamWithCurrent.map(VpnEvent.new),
      _passcodeMonitor.streamWithCurrent.map(PasscodeEvent.new),
      _devModeMonitor.streamWithCurrent.map(DevModeEvent.new),
      onScreenshot.map(ScreenshotTakenEvent.new),
      onScreenRecording.map(ScreenRecordingEvent.new),
      if (defaultTargetPlatform == TargetPlatform.android)
        onOngoingCall.map(OngoingCallEvent.new),
    ];
    final subscriptions = [
      for (final source in sources)
        source.listen(controller.add, onError: controller.addError),
    ];
    controller.onCancel = () =>
        Future.wait([for (final each in subscriptions) each.cancel()]);
  }, isBroadcast: true);

  /// Sends the results of the checks to your server until you call
  /// [SecurityReporting.stop].
  ///
  /// Optional: without it, nothing is sent. It listens to [onSecurityEvent], so
  /// call [configure] first.
  SecurityReporting startReporting(SecurityReporter reporter) =>
      SecurityReporting(onSecurityEvent, reporter);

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
  /// This is a broadcast stream, so only the first listener hears about a call
  /// that is already running.
  Stream<CallState> get onOngoingCall => _platform.onOngoingCall;

  /// Hides the windows that other apps draw over yours, or allows them again.
  ///
  /// Returns whether they are hidden now. That needs Android 12, so it is false
  /// on older versions and on iOS, where apps cannot draw over each other.
  Future<bool> setOverlayBlocking({required bool enabled}) =>
      _platform.setOverlayBlocking(enabled);

  Future<bool> isOverlayBlocked() => _platform.isOverlayBlocked();

  /// Hides the app's content from accessibility services, which malware uses to
  /// read and control the screen, or shows it again.
  ///
  /// Android 14 and later still show it to services that declare themselves
  /// accessibility tools, such as TalkBack. Older versions hide it from all of
  /// them, so blind users cannot use the app meanwhile: turn it on only for
  /// sensitive screens.
  ///
  /// Returns whether it is hidden now. Always false on iOS.
  Future<bool> setScreenControlBlocking({required bool enabled}) =>
      _platform.setScreenControlBlocking(enabled);

  Future<bool> isScreenControlBlocked() => _platform.isScreenControlBlocked();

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
      _platform.setObscuredTouchBlocking(enabled);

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
      _platform.setNativeWindowProtection(enabled);

  /// Hides the app's content in the app switcher, or shows it again.
  ///
  /// On iOS a black window covers the app whenever it is not active. That also
  /// happens behind system dialogs, Control Center and Face ID. On Android 13
  /// and later the system leaves the picture out.
  ///
  /// Returns whether it is on now. It is false on older Android versions, where
  /// [setScreenshotBlocking] hides the picture too.
  Future<bool> setAppSwitcherCover({required bool enabled}) =>
      _platform.setAppSwitcherCover(enabled);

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
      _platform.setThirdPartyKeyboardBlocking(enabled);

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
  Future<bool> isScreenshotBlocked() => _platform.isScreenshotBlocked();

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
