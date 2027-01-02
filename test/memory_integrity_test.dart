import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

MemoryIntegrityReport _report(ThreatState state, [List<String>? details]) =>
    MemoryIntegrityReport.of(ThreatStatus(state, details: details ?? const []));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('every detail of the native side has a type', () {
    // The same names as in MemoryDetector.kt and MemoryDetector.swift.
    const kinds = {
      'code:libc.so': MemoryFindingKind.changedCode,
      'writableCode:libc.so': MemoryFindingKind.writableCode,
      'code:generated': MemoryFindingKind.generatedCode,
      'table:libapp.so': MemoryFindingKind.changedTable,
      'writableTable:libapp.so': MemoryFindingKind.writableTable,
      'method:NSBundle.bundleIdentifier': MemoryFindingKind.changedMethod,
      'import:access': MemoryFindingKind.changedImport,
      'hidden:evil.dylib': MemoryFindingKind.hiddenLibrary,
      'library:memory': MemoryFindingKind.libraryInMemory,
      'fromANewerVersion:a': MemoryFindingKind.other,
      'fromANewerVersion': MemoryFindingKind.other,
    };
    final report = _report(ThreatState.detected, kinds.keys.toList());
    expect(report.findings.map((f) => f.kind), kinds.values);
    expect(kinds.values.toSet(), MemoryFindingKind.values.toSet());
    expect(report.findings.first.name, 'libc.so');
    expect(report.findings[2].name, isNull);
    expect(report.findings.last.name, isNull);
    expect(report.isComplete, isTrue);
    expect(
      {
        for (final finding in report.findings)
          if (finding.confidence == RiskConfidence.weak) finding.kind,
      },
      {
        MemoryFindingKind.generatedCode,
        MemoryFindingKind.writableTable,
        MemoryFindingKind.libraryInMemory,
      },
    );
  });

  test('a part that was not checked is never clean', () {
    final found = _report(ThreatState.detected, [
      'code:libc.so',
      'unchecked:noMemoryMap',
    ]);
    expect(found.findings, [
      const MemoryFinding(MemoryFindingKind.changedCode, name: 'libc.so'),
    ]);
    expect(found.unchecked, ['noMemoryMap']);
    expect(found.isComplete, isFalse);

    final unknown = _report(ThreatState.unknown, [
      'uncheckedCode:libc.so',
      'writableTable:liba.so',
    ]);
    expect(unknown.unchecked, ['uncheckedCode:libc.so']);
    expect(unknown.findings.single.kind, MemoryFindingKind.writableTable);
    expect(unknown.isComplete, isFalse);

    expect(_report(ThreatState.unknown).isComplete, isFalse);
    expect(_report(ThreatState.notDetected).isComplete, isTrue);
  });

  test('checkMemoryIntegrity asks the same check as checkThreat', () async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    const channel = MethodChannel('app_security_handler');
    final asked = <Object?>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      asked.add((call.arguments as Map)['id']);
      return {
        'state': 'inactive',
        'details': ['library:memory'],
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final report = await AppSecurityHandler.instance.checkMemoryIntegrity();
    expect(asked, ['memoryTampering']);
    expect(report.state, ThreatState.notDetected);
    expect(report.findings.single.kind, MemoryFindingKind.libraryInMemory);
    expect(report.status.checkedAt, isNotNull);
  });
}
