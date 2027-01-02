import 'rules.dart';

enum Severity { info, low, medium, high }

/// How sure a finding is.
enum Confidence {
  /// The file proves the setting. It does not prove that someone can use it.
  confirmed,

  /// The setting can be right. A person has to decide.
  review,

  /// A search in the source code. It can be wrong in both directions.
  heuristic,
}

class Finding {
  Finding(
    this.id, {
    required this.subject,
    this.detail,
    this.file,
    this.line,
    this.addedBy,
    this.confidence = Confidence.confirmed,
    Severity? severity,
  }) : severity = severity ?? auditRules[id]!.severity;

  /// A key of [auditRules], which has what is the same for every finding with this id.
  final String id;

  /// What it is about, such as the class of a component or a source file. An accepted
  /// finding names it, so it has no line number.
  final String subject;
  final String? detail;
  final String? file;
  final int? line;

  /// The package that added it, if the report of the manifest merger says so.
  final String? addedBy;
  final Confidence confidence;
  final Severity severity;

  /// Why it is accepted, or null if it is open.
  String? acceptedBecause;

  AuditRule get rule => auditRules[id]!;

  Map<String, Object?> toJson() => {
    'id': id,
    'title': rule.title,
    'platform': platformOf(id),
    'category': rule.category,
    'severity': severity.name,
    'confidence': confidence.name,
    'status': acceptedBecause == null ? 'open' : 'accepted',
    'acceptedBecause': ?acceptedBecause,
    'subject': subject,
    'evidence': {
      'detail': ?detail,
      'file': ?file,
      'line': ?line,
      'addedBy': ?addedBy,
    },
    'remediation': rule.fix,
    'reference': rule.reference,
  };
}

/// Collects what the parts of the audit find.
class AuditResults {
  final findings = <Finding>[];

  /// What was not read. The audit is not complete then, and never says that all is well.
  final problems = <String>[];

  /// What the reader should know, which is no reason to fail.
  final notes = <String>[];

  /// What was read.
  final inputs = <String>[];

  void add(Finding finding) => findings.add(finding);
}
