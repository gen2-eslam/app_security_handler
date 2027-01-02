import 'dart:io';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

const _root = SecurityThreat.root;
const _hooks = SecurityThreat.hooks;

ThreatStatus _found(
  List<String> details, [
  ThreatSource source = ThreatSource.local,
]) => ThreatStatus(ThreatState.detected, details: details, source: source);

const _clean = ThreatStatus(ThreatState.notDetected);
const _unknown = ThreatStatus(ThreatState.unknown);

void main() {
  tearDown(() => debugDefaultTargetPlatformOverride = null);

  test('the strongest outcome wins', () {
    const policy = RiskPolicy(
      detected: {_root: RiskOutcome.verify, _hooks: RiskOutcome.deny},
    );
    RiskOutcome outcome(Map<SecurityThreat, ThreatStatus> results) =>
        policy.evaluate(results).outcome;
    expect(outcome({}), RiskOutcome.allow);
    expect(outcome({_root: _clean}), RiskOutcome.allow);
    expect(
      outcome({
        _root: _found(['file:/sbin/su']),
      }),
      RiskOutcome.verify,
    );
    expect(
      outcome({
        _hooks: _found(['library:frida']),
        _root: _found(['file:/sbin/su']),
      }),
      RiskOutcome.deny,
    );
    expect(
      outcome({SecurityThreat.multiInstance: _found([])}),
      RiskOutcome.monitor,
    );
  });

  test('weak evidence cannot block alone', () {
    const policy = RiskPolicy(
      detected: {
        _hooks: RiskOutcome.deny,
        _root: RiskOutcome.deny,
        SecurityThreat.vpn: RiskOutcome.deny,
        SecurityThreat.automation: RiskOutcome.deny,
      },
    );
    RiskEvidence only(SecurityThreat threat, List<String> details) =>
        policy.evaluate({threat: _found(details)}).evidence.single;
    for (final (threat, details) in [
      (_hooks, ['port:27042']),
      (_hooks, ['library:memory']),
      (_root, ['build:test-keys', 'property:ro.debuggable']),
      (SecurityThreat.vpn, ['tun0']),
      (SecurityThreat.automation, ['app:io.appium.settings']),
    ]) {
      final evidence = only(threat, details);
      expect(evidence.confidence, RiskConfidence.weak, reason: '$details');
      expect(evidence.outcome, RiskOutcome.verify, reason: '$details');
    }
    for (final (threat, details) in [
      (_hooks, ['port:27042', 'code:libc.so']),
      (_root, ['app:com.topjohnwu.magisk']),
      (_root, ['property:ro.secure']),
      (_hooks, <String>[]),
    ]) {
      final evidence = only(threat, details);
      expect(evidence.confidence, RiskConfidence.moderate, reason: '$details');
      expect(evidence.outcome, RiskOutcome.deny, reason: '$details');
    }
  });

  test('one change in memory counts once', () {
    const memory = SecurityThreat.memoryTampering;
    const policy = RiskPolicy(
      detected: {_hooks: RiskOutcome.verify, memory: RiskOutcome.deny},
    );
    RiskAssessment evaluate(List<String> hooks, List<String> changes) =>
        policy.evaluate({_hooks: _found(hooks), memory: _found(changes)});

    final same = evaluate(
      ['library:frida', 'code:libc.so'],
      ['code:libc.so', 'writableCode:libc.so', 'unchecked:noMemoryMap'],
    );
    expect(same.evidence.single.threats, {_hooks, memory});
    expect(same.evidence.single.category, RiskCategory.runtime);
    expect(same.evidence.single.confidence, RiskConfidence.moderate);
    expect(same.evidence.single.signs, {
      'hooks.library',
      'hooks.code',
      'memoryTampering.code',
      'memoryTampering.writableCode',
      'memoryTampering.unchecked',
    });
    expect(same.outcome, RiskOutcome.deny);

    // Two different causes.
    final other = evaluate(['port:27042'], ['hidden:liba.so']);
    expect(other.evidence.map((e) => e.threats), [
      {_hooks},
      {memory},
    ]);
    expect(other.evidence.first.confidence, RiskConfidence.weak);
    expect(other.outcome, RiskOutcome.deny);
  });

  test('a device that the server refused counts once', () {
    final assessment = const RiskPolicy(detected: {_root: RiskOutcome.verify})
        .evaluate({
          _root: _found([], ThreatSource.server),
          SecurityThreat.bootloader: _found([], ThreatSource.server),
          SecurityThreat.emulator: _found([], ThreatSource.server),
          SecurityThreat.appIntegrity: _found([], ThreatSource.server),
        });
    expect(assessment.evidence.map((e) => e.threats), [
      {SecurityThreat.appIntegrity},
      {_root, SecurityThreat.bootloader, SecurityThreat.emulator},
    ]);
    expect(assessment.evidence.last.confidence, RiskConfidence.strong);
    expect(assessment.outcome, RiskOutcome.verify);
  });

  test('unknown is a gap, never safe and never a finding', () {
    const policy = RiskPolicy(unknown: {_hooks: RiskOutcome.retry});
    final results = {
      _hooks: _unknown,
      _root: _unknown,
      SecurityThreat.adb: const ThreatStatus(
        ThreatState.unknown,
        details: ['notSupported'],
      ),
    };
    final assessment = policy.evaluate(results);
    expect(assessment.outcome, RiskOutcome.retry);
    expect(assessment.unavailable, {_hooks, _root});
    expect(assessment.unsupported, {SecurityThreat.adb});
    expect(assessment.evidence, isEmpty);
    expect(const RiskPolicy().evaluate(results).outcome, RiskOutcome.allow);

    const boot = {
      SecurityThreat.bootloader: ThreatStatus(
        ThreatState.unknown,
        details: ['notSupported'],
      ),
    };
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    expect(policy.evaluate(boot).unavailable, hasLength(1));
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    expect(policy.evaluate(boot).unsupported, hasLength(1));
  });

  test('knows when the server was away and when the results are old', () {
    const policy = RiskPolicy(fallback: RiskOutcome.warn);
    const away = ThreatStatus(
      ThreatState.notDetected,
      source: ThreatSource.fallback,
    );
    final assessment = policy.evaluate({_root: away});
    expect(assessment.isFallback, isTrue);
    expect(assessment.outcome, RiskOutcome.warn);

    final time = DateTime(2026);
    for (final (age, isStale) in [
      (Duration.zero, false),
      (const Duration(minutes: 5), false),
      (const Duration(minutes: 6), true),
      (const Duration(minutes: -1), true),
    ]) {
      final old = policy.evaluate(
        {_root: _clean},
        checkedAt: time,
        now: time.add(age),
      );
      expect(old.isStale, isStale, reason: '$age');
      expect(old.outcome, isStale ? RiskOutcome.retry : RiskOutcome.allow);
    }
  });

  test('an old version of TLS has a sign of its own', () {
    final evidence = const RiskPolicy().evaluate({
      SecurityThreat.insecureSettings: _found(['tls:a.com']),
    }).evidence;
    expect(evidence.single.signs, {'insecureSettings.tls'});
  });

  test('its signs have no names, paths or addresses', () {
    final evidence = const RiskPolicy().evaluate({
      _root: _found(['file:/sbin/su', 'file:/su', 'app:com.x', 'com.new']),
      SecurityThreat.vpn: _found(['tun0']),
      SecurityThreat.trafficInterception: _found(['proxy:10.0.0.2:8888']),
    }).evidence;
    expect(evidence.map((e) => e.signs), [
      {'root.file', 'root.app', 'root.other'},
      {'vpn.other'},
      {'trafficInterception.proxy'},
    ]);
  });

  test('knows every kind that the native code can find', () {
    final kinds = {
      for (final folder in ['android/src/main/kotlin', 'ios'])
        for (final file in Directory(folder).listSync(recursive: true))
          if (file is File && RegExp(r'\.(kt|swift)$').hasMatch(file.path))
            for (final match in RegExp(
              r'"([a-zA-Z]+):(\$|\\\()',
            ).allMatches(file.readAsStringSync()))
              match[1]!,
      // Those two are reasons for an unknown answer, and no findings.
    }..removeAll({'error', 'uncheckedCode'});
    expect(kinds, isNotEmpty);
    for (final kind in kinds) {
      final evidence = const RiskPolicy().evaluate({
        _root: _found(['$kind:x']),
      }).evidence;
      expect(evidence.single.signs, {'root.$kind'});
    }
  });

  group('required evidence', () {
    final now = DateTime(2027, 1, 1, 12);
    const root = SecurityThreat.root;
    const fine = ThreatStatus(ThreatState.notDetected);
    const policy = RiskPolicy(
      required: {root},
      missing: RiskOutcome.deny,
      fallback: RiskOutcome.allow,
    );

    test('is missing without a clear answer', () {
      expect(policy.evaluate(const {root: fine}).outcome, RiskOutcome.allow);
      for (final results in const <Map<SecurityThreat, ThreatStatus>>[
        {},
        {SecurityThreat.hooks: fine},
        {root: ThreatStatus(ThreatState.unknown)},
        {
          root: ThreatStatus(ThreatState.unknown, details: ['notSupported']),
        },
        {
          root: ThreatStatus(
            ThreatState.notDetected,
            source: ThreatSource.fallback,
          ),
        },
      ]) {
        final risk = policy.evaluate(results);
        expect(risk.missing, {root}, reason: '$results');
        expect(risk.outcome, RiskOutcome.deny);
        expect(const RiskPolicy().evaluate(results).missing, isEmpty);
      }
      // It was found, which is an answer with an outcome of its own.
      final found = policy.evaluate(const {
        root: ThreatStatus(ThreatState.detected),
      });
      expect(found.missing, isEmpty);
      expect(found.outcome, RiskOutcome.monitor);
    });

    test('can never be allowed away', () {
      const lax = RiskPolicy(required: {root}, missing: RiskOutcome.allow);
      expect(lax.evaluate(const {}).outcome, RiskOutcome.monitor);
    });

    test('can have to come from the server', () {
      const strict = RiskPolicy(requiredFromServer: {root});
      expect(strict.evaluate(const {root: fine}).missing, {root});
      expect(
        strict.evaluate(const {
          root: ThreatStatus(
            ThreatState.notDetected,
            source: ThreatSource.server,
          ),
        }).outcome,
        RiskOutcome.allow,
      );
    });

    test('can be too old, each by its own limit', () {
      ThreatStatus before(Duration age) =>
          ThreatStatus(ThreatState.notDetected, checkedAt: now.subtract(age));
      const limited = RiskPolicy(
        required: {root},
        maxAgeOf: {
          root: Duration(minutes: 1),
          SecurityThreat.hooks: Duration(minutes: 10),
          SecurityThreat.vpn: Duration(minutes: 1),
        },
      );
      RiskAssessment of(ThreatStatus status) => limited.evaluate({
        root: status,
        SecurityThreat.hooks: before(const Duration(minutes: 5)),
      }, now: now);

      final young = of(before(const Duration(seconds: 30)));
      expect(young.stale, isEmpty);
      expect(young.outcome, RiskOutcome.allow);
      for (final status in [
        before(const Duration(minutes: 2)),
        // The clock was moved back.
        before(const Duration(minutes: -1)),
        fine,
      ]) {
        final old = of(status);
        expect(old.stale, {root});
        expect(old.missing, {root});
        expect(old.outcome, RiskOutcome.verify);
      }
      // Not required, so it only has to be checked again.
      final hooks = limited.evaluate({
        root: before(Duration.zero),
        SecurityThreat.hooks: before(const Duration(hours: 1)),
      }, now: now);
      expect(hooks.missing, isEmpty);
      expect(hooks.outcome, RiskOutcome.retry);
    });
  });
}
