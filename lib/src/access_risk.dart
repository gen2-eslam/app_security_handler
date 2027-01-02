import 'package:flutter/foundation.dart';

import 'server_verification.dart';

/// What another app on the device could do, as Google's app access risk names it.
enum AppCapability {
  /// It is only installed. Almost every device has such apps.
  installed,

  /// It runs and could see the screen.
  capturing,

  /// It runs and could control the device, and read what goes into the app.
  controlling,

  /// It runs and could draw over the app.
  overlays,

  /// Something that this version does not know.
  other,
}

/// One value of Google's `appsDetected`. It is about what apps could do, and no
/// proof that one of them does it. Google does not say which app it is.
enum AccessSignal {
  knownInstalled('KNOWN_INSTALLED', AppCapability.installed, true),
  unknownInstalled('UNKNOWN_INSTALLED', AppCapability.installed, false),
  knownCapturing('KNOWN_CAPTURING', AppCapability.capturing, true),
  unknownCapturing('UNKNOWN_CAPTURING', AppCapability.capturing, false),
  knownControlling('KNOWN_CONTROLLING', AppCapability.controlling, true),
  unknownControlling('UNKNOWN_CONTROLLING', AppCapability.controlling, false),
  knownOverlays('KNOWN_OVERLAYS', AppCapability.overlays, true),
  unknownOverlays('UNKNOWN_OVERLAYS', AppCapability.overlays, false),

  /// A value that this version does not know.
  other(null, AppCapability.other, null);

  const AccessSignal(this._google, this.capability, this.isKnownToPlay);

  factory AccessSignal._parse(String value) => values.firstWhere(
    (signal) => signal._google == value,
    orElse: () => other,
  );

  final String? _google;
  final AppCapability capability;

  /// Whether the app came from Google Play or with the system. An honest app can be
  /// false too, for example one in another profile of the device. Null for [other].
  final bool? isKnownToPlay;
}

/// Google's app access risk, as your server read it from the token.
@immutable
class AccessRisk {
  /// Without any [signals], Google did not evaluate it, for example because it does
  /// not trust the device: one that was looked at
  /// always has at least an installed app.
  AccessRisk(Set<AccessSignal> signals) : signals = Set.unmodifiable(signals);

  /// Reads Google's `appAccessRiskVerdict` as it is. A text that this version does
  /// not know is [AccessSignal.other]. Anything else than a list of texts counts as
  /// not evaluated: it must not hide the rest of the verdict.
  factory AccessRisk.fromJson(Object? json) => AccessRisk({
    if (json case {'appsDetected': final List<Object?> values}
        when values.every((value) => value is String))
      for (final value in values) AccessSignal._parse(value! as String),
  });

  final Set<AccessSignal> signals;

  bool get isEvaluated => signals.isNotEmpty;

  @override
  bool operator ==(Object other) =>
      other is AccessRisk && setEquals(other.signals, signals);

  @override
  int get hashCode => Object.hashAllUnordered(signals);

  @override
  String toString() =>
      'AccessRisk(${isEvaluated ? signals.map((s) => s.name).join(', ') : 'notEvaluated'})';
}

/// Google's `playProtectVerdict`, as your server read it from the token.
enum PlayProtectState {
  /// It is on and found nothing.
  noIssues('NO_ISSUES'),

  /// It is on, but has not scanned yet.
  noData('NO_DATA'),

  /// It is off. Honest users turn it off too.
  possibleRisk('POSSIBLE_RISK'),

  /// It found apps that could do harm.
  mediumRisk('MEDIUM_RISK'),

  /// It found dangerous apps.
  highRisk('HIGH_RISK'),

  /// Google did not evaluate it.
  unevaluated('UNEVALUATED'),

  /// A value that this version does not know.
  other(null);

  const PlayProtectState(this._google);

  /// Reads Google's text. One that this version does not know is [other].
  factory PlayProtectState.parse(String value) =>
      values.firstWhere((state) => state._google == value, orElse: () => other);

  final String? _google;

  /// Whether it found harmful apps. False does not mean that there are none.
  bool get hasFoundApps => this == mediumRisk || this == highRisk;
}

/// How much is known about one [AppCapability]. Only [notFound] means that Google
/// looked and found nothing.
enum SignalState {
  found,
  notFound,

  /// Google left it out, although it is turned on.
  notEvaluated,

  /// Your server did not send it, for example because it is not turned on in the
  /// Play Console. Always so on iOS.
  notReported,

  /// No verdict has come from your server.
  noAnswer,
}

/// What the newest verdict of your server said about other apps on the device.
///
/// These are not threats: no check, policy or gate uses them. See
/// `doc/app_access_risk.md` for how to react.
@immutable
class AccessRiskReport {
  /// Before any verdict.
  @internal
  const AccessRiskReport.noAnswer()
    : apps = null,
      playProtect = null,
      checkedAt = null,
      isCurrent = false;

  @internal
  AccessRiskReport.of(ServerVerdict verdict, DateTime this.checkedAt)
    : apps = verdict.accessRisk,
      playProtect = verdict.playProtect,
      isCurrent = true;

  AccessRiskReport._outdated(AccessRiskReport before)
    : apps = before.apps,
      playProtect = before.playProtect,
      checkedAt = before.checkedAt,
      isCurrent = false;

  /// Null if your server did not send it, or gave no answer. See [stateOf].
  final AccessRisk? apps;

  /// Null if your server did not send it, or gave no answer.
  final PlayProtectState? playProtect;

  /// When the app asked Google for the proof, by the clock of the device. Apps can
  /// start and stop after that. Null if no verdict has come.
  final DateTime? checkedAt;

  /// False if a request failed after this came, or if nothing came yet. The signals
  /// are then still the ones from [checkedAt], and never turn into clean ones.
  final bool isCurrent;

  /// Look at [isCurrent] and [checkedAt] too, because this can be an old answer.
  SignalState stateOf(AppCapability capability) {
    final risk = apps;
    if (checkedAt == null) return SignalState.noAnswer;
    if (risk == null) return SignalState.notReported;
    if (!risk.isEvaluated) return SignalState.notEvaluated;
    return risk.signals.any((signal) => signal.capability == capability)
        ? SignalState.found
        : SignalState.notFound;
  }

  /// The same signals after a request that failed.
  @internal
  AccessRiskReport outdated() => AccessRiskReport._outdated(this);

  @override
  bool operator ==(Object other) =>
      other is AccessRiskReport &&
      other.apps == apps &&
      other.playProtect == playProtect &&
      other.checkedAt == checkedAt &&
      other.isCurrent == isCurrent;

  @override
  int get hashCode => Object.hash(apps, playProtect, checkedAt, isCurrent);

  @override
  String toString() =>
      'AccessRiskReport($apps, playProtect: ${playProtect?.name}, '
      'checkedAt: $checkedAt, isCurrent: $isCurrent)';
}

/// What [AccessRiskReport] can call a callback for.
@internal
enum AccessRiskKind {
  control,
  capture,
  overlay,
  playProtect;

  bool isIn(AccessRiskReport report) => switch (this) {
    control => _has(report, AppCapability.controlling),
    capture => _has(report, AppCapability.capturing),
    overlay => _has(report, AppCapability.overlays),
    playProtect => report.playProtect?.hasFoundApps ?? false,
  };

  static bool _has(AccessRiskReport report, AppCapability capability) =>
      report.stateOf(capability) == SignalState.found;
}
