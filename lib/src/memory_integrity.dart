import 'package:flutter/foundation.dart';

import 'risk_policy.dart';
import 'security_threat.dart';

/// What is not as the system left it in the app's own memory.
enum MemoryFindingKind {
  /// The code of a library differs from its file, or the kernel says that it was
  /// written to.
  changedCode,

  /// The code of a library can be written to.
  writableCode,

  /// Code outside any file. Frameworks also make some.
  generatedCode,

  /// A table of functions leads to code that does not belong there.
  changedTable,

  /// A table of functions that is read-only can be written to again.
  writableTable,

  /// A Java or Objective-C method leads to other code.
  changedMethod,

  /// A system function that this package needs leads to another library.
  changedImport,

  /// A library that hides from the system's list.
  hiddenLibrary,

  /// A library without a file.
  libraryInMemory,

  /// A kind that this version does not know.
  other,
}

/// One change that [MemoryIntegrityReport] has.
@immutable
class MemoryFinding {
  @internal
  const MemoryFinding(this.kind, {this.name});

  /// Reads one of [ThreatStatus.details].
  @internal
  factory MemoryFinding.fromDetail(String detail) {
    final colon = detail.indexOf(':');
    final name = colon < 0 ? null : detail.substring(colon + 1);
    return switch (colon < 0 ? detail : detail.substring(0, colon)) {
      'code' when name == 'generated' => const MemoryFinding(
        MemoryFindingKind.generatedCode,
      ),
      'library' when name == 'memory' => const MemoryFinding(
        MemoryFindingKind.libraryInMemory,
      ),
      'code' => MemoryFinding(MemoryFindingKind.changedCode, name: name),
      'writableCode' => MemoryFinding(
        MemoryFindingKind.writableCode,
        name: name,
      ),
      'table' => MemoryFinding(MemoryFindingKind.changedTable, name: name),
      'writableTable' => MemoryFinding(
        MemoryFindingKind.writableTable,
        name: name,
      ),
      'method' => MemoryFinding(MemoryFindingKind.changedMethod, name: name),
      'import' => MemoryFinding(MemoryFindingKind.changedImport, name: name),
      'hidden' => MemoryFinding(MemoryFindingKind.hiddenLibrary, name: name),
      _ => const MemoryFinding(MemoryFindingKind.other),
    };
  }

  final MemoryFindingKind kind;

  /// The file name of the library, or the name of the function. Never an address, a
  /// path or what the memory has. Null if there is none.
  final String? name;

  /// How sure it is that someone changed the app, not how bad that would be. Honest
  /// libraries and the system can cause [RiskConfidence.weak] ones, so those alone
  /// are never a detection.
  RiskConfidence get confidence => switch (kind) {
    MemoryFindingKind.generatedCode ||
    MemoryFindingKind.writableTable ||
    MemoryFindingKind.libraryInMemory => RiskConfidence.weak,
    _ => RiskConfidence.moderate,
  };

  @override
  bool operator ==(Object other) =>
      other is MemoryFinding && other.kind == kind && other.name == name;

  @override
  int get hashCode => Object.hash(kind, name);

  @override
  String toString() =>
      'MemoryFinding(${kind.name}${name == null ? '' : ': $name'})';
}

/// The result of `AppSecurityHandler.checkMemoryIntegrity`.
@immutable
class MemoryIntegrityReport {
  /// Reads the result of [SecurityThreat.memoryTampering], for example from a
  /// callback.
  factory MemoryIntegrityReport.of(ThreatStatus status) {
    const gap = 'unchecked:';
    final details = status.details;
    final isUnknown = status.state == ThreatState.unknown;
    return MemoryIntegrityReport._(
      status: status,
      findings: List.unmodifiable([
        for (final detail in isUnknown ? details.skip(1) : details)
          if (!detail.startsWith(gap)) MemoryFinding.fromDetail(detail),
      ]),
      unchecked: List.unmodifiable([
        // The reason comes first.
        if (isUnknown) details.firstOrNull ?? 'noAnswer',
        for (final detail in details)
          if (detail.startsWith(gap)) detail.substring(gap.length),
      ]),
    );
  }

  const MemoryIntegrityReport._({
    required this.status,
    required this.findings,
    required this.unchecked,
  });

  /// The same as from `checkThreat`, with the time of the check.
  final ThreatStatus status;

  /// Also those that are too weak for a detection.
  final List<MemoryFinding> findings;

  /// Why a part could not be checked, such as `noMemoryMap`. It can have a reason
  /// although something was found.
  final List<String> unchecked;

  ThreatState get state => status.state;

  /// Whether no important part is known to be missing. Other libraries that could
  /// not be compared are not listed.
  bool get isComplete => unchecked.isEmpty;

  @override
  String toString() =>
      'MemoryIntegrityReport(${state.name}, findings: $findings, '
      'unchecked: $unchecked)';
}
