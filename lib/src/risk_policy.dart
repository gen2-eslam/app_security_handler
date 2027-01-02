import 'package:flutter/foundation.dart';

import 'security_threat.dart';

/// What to do, from the mildest to the strongest.
///
/// These are only names: the package never acts on them. Your app does, and your
/// server decides about anything that matters.
enum RiskOutcome {
  allow,

  /// Go on, and record it.
  monitor,

  /// Tell the user.
  warn,

  /// Check again before the action.
  retry,

  /// Ask for another proof of who the user is.
  verify,
  deny,
}

/// How good the evidence for a threat is. It is not how bad the threat is.
enum RiskConfidence {
  /// Honest devices can cause it too, or it is easy to fake.
  weak,

  /// A check on the device found it. Such a check can be wrong or be hidden from.
  moderate,

  /// Your server found it.
  strong,
}

/// What the evidence is about.
enum RiskCategory { device, runtime, app, network, user, identity }

/// One threat that was found, or several that have the same cause.
@immutable
class RiskEvidence {
  @internal
  const RiskEvidence({
    required this.threats,
    required this.category,
    required this.confidence,
    required this.source,
    required this.outcome,
    this.signs = const {},
  });

  /// More than one if your server refused the whole device: Google does not say
  /// whether that is root, the bootloader or an emulator. Also if
  /// [SecurityThreat.hooks] and [SecurityThreat.memoryTampering] found the same change.
  final Set<SecurityThreat> threats;

  final RiskCategory category;
  final RiskConfidence confidence;
  final ThreatSource source;

  /// What the policy says about it.
  final RiskOutcome outcome;

  /// What kinds of things were found, such as `root.file`. They stay the same
  /// between versions, and have no paths, names of apps or addresses. A kind that
  /// this version does not know is `other`.
  final Set<String> signs;

  @override
  String toString() =>
      'RiskEvidence(${threats.map((t) => t.name).join(', ')}: ${outcome.name})';
}

/// The result of [RiskPolicy.evaluate].
@immutable
class RiskAssessment {
  @internal
  const RiskAssessment({
    required this.outcome,
    required this.evidence,
    required this.unavailable,
    required this.unsupported,
    required this.isFallback,
    required this.isStale,
    this.missing = const {},
    this.stale = const {},
  });

  /// The strongest outcome of all.
  final RiskOutcome outcome;

  final List<RiskEvidence> evidence;

  /// The checks that gave no answer. They are not safe, only unknown.
  final Set<SecurityThreat> unavailable;

  /// The checks that this device does not have.
  final Set<SecurityThreat> unsupported;

  /// Whether the device had to answer instead of your server.
  final bool isFallback;

  /// Whether the results are older than [RiskPolicy.maxAge].
  final bool isStale;

  /// The threats in [RiskPolicy.required] without the evidence that the policy
  /// needs: there is no result, no answer, not from the required source, or it is
  /// too old.
  final Set<SecurityThreat> missing;

  /// The results that are older than [RiskPolicy.maxAgeOf] allows.
  final Set<SecurityThreat> stale;
}

/// Turns the results of the checks into one outcome.
///
/// Optional, and only a calculation: it runs no check, keeps nothing and sends
/// nothing. Make one for each kind of action:
///
/// ```dart
/// const transfer = RiskPolicy(
///   detected: {
///     SecurityThreat.root: RiskOutcome.verify,
///     SecurityThreat.hooks: RiskOutcome.deny,
///   },
///   unknown: {SecurityThreat.hooks: RiskOutcome.retry},
/// );
/// final results = await security.checkAllThreats();
/// final outcome = transfer.evaluate(results).outcome;
/// ```
///
/// There is no score. A number would look exact, but nobody has measured how
/// often each check is right on the phones of your users.
@immutable
class RiskPolicy {
  const RiskPolicy({
    this.detected = const {},
    this.otherDetected = RiskOutcome.monitor,
    this.unknown = const {},
    this.fallback = RiskOutcome.allow,
    this.weakLimit = RiskOutcome.verify,
    this.maxAge = const Duration(minutes: 5),
    this.required = const {},
    this.requiredFromServer = const {},
    this.missing = RiskOutcome.verify,
    this.maxAgeOf = const {},
  });

  /// The outcome for each threat that is found.
  final Map<SecurityThreat, RiskOutcome> detected;

  /// The outcome for a threat that is found but not in [detected].
  final RiskOutcome otherDetected;

  /// The outcome for a check without an answer. One that is not here changes
  /// nothing, but is in [RiskAssessment.unavailable].
  final Map<SecurityThreat, RiskOutcome> unknown;

  /// The outcome when your server could not be reached or gave no verdict at all,
  /// however many checks that affects. Someone can block the network to cause it.
  final RiskOutcome fallback;

  /// The strongest outcome that [RiskConfidence.weak] evidence can lead to.
  final RiskOutcome weakLimit;

  /// Older results lead at least to [RiskOutcome.retry].
  final Duration maxAge;

  /// The threats that need a clear answer, found or not found. Without one the
  /// outcome is at least [missing]. That is also so if the map has no result for it,
  /// for example because the check is not in `SecurityConfig.threats`, if the device
  /// does not have the check, or if the device answered in place of your server.
  ///
  /// Not every check exists on both platforms, so give each platform its own set.
  final Set<SecurityThreat> required;

  /// Like [required], but only an answer of your server counts.
  final Set<SecurityThreat> requiredFromServer;

  /// The outcome when [required] evidence is missing. It is never milder than
  /// [RiskOutcome.monitor].
  final RiskOutcome missing;

  /// How old the result of a check can be, by [ThreatStatus.checkedAt]. For a check
  /// of your server, that is when it gave the verdict. An older result, or one
  /// without a time, leads at least to [RiskOutcome.retry], and does not count for
  /// [required].
  final Map<SecurityThreat, Duration> maxAgeOf;

  /// [checkedAt] is when you got [results], by default [now].
  RiskAssessment evaluate(
    Map<SecurityThreat, ThreatStatus> results, {
    DateTime? checkedAt,
    DateTime? now,
  }) {
    final time = now ?? DateTime.now();
    final age = time.difference(checkedAt ?? time);
    // The clock was moved back if it is negative.
    final isStale = age.isNegative || age > maxAge;

    final unavailable = <SecurityThreat>{};
    final unsupported = <SecurityThreat>{};
    final evidence = <RiskEvidence>[];
    final refusedDevice = <SecurityThreat>{};
    for (final MapEntry(key: threat, value: status) in results.entries) {
      switch (status.state) {
        case ThreatState.notDetected:
          break;
        case ThreatState.unknown:
          (isUnsupported(threat, status) ? unsupported : unavailable).add(
            threat,
          );
        case ThreatState.detected
            when status.source == ThreatSource.server &&
                _decidedTogether.contains(threat):
          refusedDevice.add(threat);
        case ThreatState.detected:
          evidence.add(_evidenceOf(threat, status));
      }
    }
    if (refusedDevice.isNotEmpty) {
      evidence.add(
        RiskEvidence(
          threats: refusedDevice,
          category: RiskCategory.device,
          confidence: RiskConfidence.strong,
          source: ThreatSource.server,
          outcome: _strongest(refusedDevice.map(_outcomeOf)),
        ),
      );
    }

    _mergeMemory(results, evidence);

    bool isOld(SecurityThreat threat) {
      final limit = maxAgeOf[threat];
      final status = results[threat];
      if (limit == null || status == null) return false;
      final at = status.checkedAt;
      if (at == null) return true;
      final age = time.difference(at);
      return age.isNegative || age > limit;
    }

    final stale = {
      for (final threat in maxAgeOf.keys)
        if (isOld(threat)) threat,
    };
    bool isClear(SecurityThreat threat) {
      final status = results[threat];
      return status != null &&
          status.state != ThreatState.unknown &&
          status.source != ThreatSource.fallback &&
          !stale.contains(threat) &&
          (status.source == ThreatSource.server ||
              !requiredFromServer.contains(threat));
    }

    final missing = {
      for (final threat in {...required, ...requiredFromServer})
        if (!isClear(threat)) threat,
    };

    final isFallback = results.values.any(
      (status) => status.source == ThreatSource.fallback,
    );
    return RiskAssessment(
      outcome: _strongest([
        for (final each in evidence) each.outcome,
        for (final threat in unavailable) ?unknown[threat],
        if (isFallback) fallback,
        if (isStale || stale.isNotEmpty) RiskOutcome.retry,
        if (missing.isNotEmpty) ...[this.missing, RiskOutcome.monitor],
      ]),
      evidence: List.unmodifiable(evidence),
      unavailable: Set.unmodifiable(unavailable),
      unsupported: Set.unmodifiable(unsupported),
      isFallback: isFallback,
      isStale: isStale,
      missing: Set.unmodifiable(missing),
      stale: Set.unmodifiable(stale),
    );
  }

  static const _decidedTogether = {
    SecurityThreat.root,
    SecurityThreat.bootloader,
    SecurityThreat.emulator,
  };

  /// Both checks use the same scan, so one change would count twice.
  static void _mergeMemory(
    Map<SecurityThreat, ThreatStatus> results,
    List<RiskEvidence> evidence,
  ) {
    const both = {SecurityThreat.hooks, SecurityThreat.memoryTampering};
    final same = evidence.where((e) => both.containsAll(e.threats)).toList();
    if (same.length < 2) return;
    final [first, second] = same;
    final details = results[first.threats.single]!.details.toSet();
    if (!results[second.threats.single]!.details.any(details.contains)) return;
    evidence
      ..[evidence.indexOf(first)] = RiskEvidence(
        threats: both,
        category: first.category,
        confidence: first.confidence.index >= second.confidence.index
            ? first.confidence
            : second.confidence,
        source: first.source,
        outcome: _strongest([first.outcome, second.outcome]),
        signs: {...first.signs, ...second.signs},
      )
      ..remove(second);
  }

  RiskOutcome _outcomeOf(SecurityThreat threat) =>
      detected[threat] ?? otherDetected;

  RiskEvidence _evidenceOf(SecurityThreat threat, ThreatStatus status) {
    final isWeak =
        status.source != ThreatSource.server &&
        (_weakThreats.contains(threat) ||
            status.details.isNotEmpty &&
                status.details.every((detail) => _isWeak(threat, detail)));
    final outcome = _outcomeOf(threat);
    return RiskEvidence(
      threats: {threat},
      category: _categoryOf(threat),
      confidence: switch (status.source) {
        ThreatSource.server => RiskConfidence.strong,
        _ when isWeak => RiskConfidence.weak,
        _ => RiskConfidence.moderate,
      },
      source: status.source,
      outcome: isWeak && outcome.index > weakLimit.index ? weakLimit : outcome,
      signs: {
        for (final detail in status.details)
          '${threat.name}.${_kindOf(detail)}',
      },
    );
  }

  static RiskOutcome _strongest(Iterable<RiskOutcome> outcomes) =>
      outcomes.fold(RiskOutcome.allow, (a, b) => a.index >= b.index ? a : b);

  /// Honest people often have these.
  static const _weakThreats = {
    SecurityThreat.vpn,
    SecurityThreat.devMode,
    SecurityThreat.adb,
    SecurityThreat.passcodeNotSet,
    SecurityThreat.unsecureWifi,
    SecurityThreat.deviceBinding,
    SecurityThreat.deviceIdChanged,
    SecurityThreat.biometricsChanged,
    SecurityThreat.outdatedSystem,
    SecurityThreat.trafficInterception,
    SecurityThreat.screenshot,
    SecurityThreat.screenRecording,
    SecurityThreat.ongoingCall,
  };

  /// Whether something honest is known to cause it, or anyone can fake it.
  static bool _isWeak(SecurityThreat threat, String detail) =>
      // A test tool that is only installed.
      threat == SecurityThreat.automation && detail.startsWith('app:') ||
      const {
        'library:memory',
        'mount:writable',
        'build:test-keys',
        'property:ro.debuggable',
        'changedCodeAllowed',
      }.contains(detail) ||
      const [
        'port:',
        'playGames:',
        'installer:',
        'writableTable:',
      ].any(detail.startsWith);

  static String _kindOf(String detail) {
    final kind = detail.split(':').first;
    return _kinds.contains(kind) ? kind : 'other';
  }

  static const _kinds = {
    'answer', 'apk', 'app', 'backup', 'board', 'build', 'bundle', //
    'certificate', 'changed', 'changedCodeAllowed', 'class', 'clonedUser',
    'code', 'dart', 'debuggable', 'device', 'deviceChanged', 'exported',
    'exportedPath', 'file', 'fileSharing', 'fingerprint', 'folder',
    'forwardSecrecy', 'hardware', 'hidden', 'http', 'import', 'installer',
    'ios', 'java', 'library', 'manufacturer', 'method', 'model', 'monkey',
    'mount', 'native', 'normalPermission', 'offsetSeconds', 'open', 'package',
    'pipe', 'playGames', 'port', 'product', 'property', 'provider',
    'provisioningProfile', 'proxy', 'reinstalled', 'removed', 'renderer',
    'revokedKey', 'sandbox', 'sdk', 'securityPatch', 'selfSignedSystem',
    'selinux', 'sensor', 'signature', 'simulated', 'simulator', 'software',
    'softwareAttestation', 'table', 'team', 'testHarness', 'thread', 'tls',
    'trollStore', 'uid', 'unchecked', 'undefinedPermission', 'unlocked',
    'unverifiedSystem', 'verificationFailed', 'volume', 'writableCode',
    'writableTable',
  };

  static RiskCategory _categoryOf(SecurityThreat threat) => switch (threat) {
    SecurityThreat.root ||
    SecurityThreat.emulator ||
    SecurityThreat.bootloader ||
    SecurityThreat.secureHardwareMissing ||
    SecurityThreat.outdatedSystem ||
    SecurityThreat.timeSpoofing ||
    SecurityThreat.passcodeNotSet ||
    SecurityThreat.adb ||
    SecurityThreat.devMode => RiskCategory.device,
    SecurityThreat.hooks ||
    SecurityThreat.memoryTampering ||
    SecurityThreat.debugger ||
    SecurityThreat.multiInstance ||
    SecurityThreat.automation => RiskCategory.runtime,
    SecurityThreat.appIntegrity ||
    SecurityThreat.unofficialStore ||
    SecurityThreat.obfuscationIssues ||
    SecurityThreat.insecureSettings => RiskCategory.app,
    SecurityThreat.unsecureWifi ||
    SecurityThreat.trafficInterception ||
    SecurityThreat.vpn => RiskCategory.network,
    SecurityThreat.untrustedAccessibility ||
    SecurityThreat.untrustedKeyboard ||
    SecurityThreat.locationSpoofing ||
    SecurityThreat.screenshot ||
    SecurityThreat.screenRecording ||
    SecurityThreat.ongoingCall => RiskCategory.user,
    SecurityThreat.deviceBinding ||
    SecurityThreat.deviceIdChanged ||
    SecurityThreat.biometricsChanged => RiskCategory.identity,
  };
}
