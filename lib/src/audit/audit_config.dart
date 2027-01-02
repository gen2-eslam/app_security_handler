import 'dart:convert';

import 'finding.dart';
import 'rules.dart';

/// Something the person who runs the audit has to correct first.
class AuditUsageError implements Exception {
  const AuditUsageError(this.message);

  final String message;

  @override
  String toString() => message;
}

/// A finding that the app keeps, and why.
class Acceptance {
  Acceptance(this.id, this.subject, this.reason);

  final String id;
  final String subject;
  final String reason;
  bool used = false;
}

/// The `security_audit.json` of an app.
///
/// An unknown key is an error, because a typing mistake would hide that a rule is off.
class AuditConfig {
  AuditConfig({
    this.accepted = const [],
    this.expectedExported = const {},
    this.expectedPermissions = const {},
    this.expectedHosts,
    this.failOn = Severity.medium,
    this.failOnHeuristics = false,
  });

  factory AuditConfig.parse(String text) {
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw const AuditUsageError('The config is not JSON');
    }
    final config = _object(json, 'The config');
    _onlyKeys(config, const {
      'accepted',
      'expectedExported',
      'expectedPermissions',
      'expectedHosts',
      'failOn',
      'failOnHeuristics',
    }, 'the config');
    final permissions = _object(
      config['expectedPermissions'] ?? const <String, Object?>{},
      'expectedPermissions',
    );
    _onlyKeys(permissions, const {'android', 'ios'}, 'expectedPermissions');
    final heuristics = config['failOnHeuristics'] ?? false;
    if (heuristics is! bool) {
      throw const AuditUsageError('failOnHeuristics is not true or false');
    }
    final failOn = config['failOn'];
    final accepted = config['accepted'] ?? const <Object?>[];
    if (accepted is! List) {
      throw const AuditUsageError('accepted is not a list');
    }
    return AuditConfig(
      accepted: [for (final each in accepted) _acceptance(each)],
      expectedExported: _texts(config['expectedExported'], 'expectedExported'),
      expectedPermissions: {
        for (final MapEntry(:key, :value) in permissions.entries)
          key: _texts(value, 'expectedPermissions.$key'),
      },
      expectedHosts: config.containsKey('expectedHosts')
          ? _texts(
              config['expectedHosts'],
              'expectedHosts',
            ).map((each) => each.toLowerCase()).toSet()
          : null,
      failOn: failOn == null ? Severity.medium : severityNamed(failOn),
      failOnHeuristics: heuristics,
    );
  }

  final List<Acceptance> accepted;
  final Set<String> expectedExported;

  /// For `android` and `ios`. A platform that is not here has no list to compare with.
  final Map<String, Set<String>> expectedPermissions;

  /// Null without a list to compare with.
  final Set<String>? expectedHosts;
  final Severity failOn;
  final bool failOnHeuristics;

  static Severity severityNamed(Object? name) =>
      Severity.values.where((each) => each.name == name).firstOrNull ??
      (throw AuditUsageError(
        'The severity is one of ${Severity.values.map((e) => e.name).join(', ')}',
      ));

  static Acceptance _acceptance(Object? json) {
    final entry = _object(json, 'An entry of accepted');
    _onlyKeys(entry, const {'id', 'subject', 'reason'}, 'an entry of accepted');
    final id = entry['id'];
    final subject = entry['subject'];
    final reason = entry['reason'];
    if (id is! String || !auditRules.containsKey(id)) {
      throw const AuditUsageError('An entry of accepted has no known id');
    }
    if (subject is! String || subject.isEmpty) {
      throw AuditUsageError('The entry for $id has no subject');
    }
    if (reason is! String || reason.trim().isEmpty) {
      throw AuditUsageError('The entry for $id has no reason');
    }
    return Acceptance(id, subject, reason.trim());
  }

  static Map<String, Object?> _object(Object? json, String what) =>
      json is Map<String, Object?>
      ? json
      : throw AuditUsageError('$what is not a JSON object');

  static void _onlyKeys(
    Map<String, Object?> json,
    Set<String> known,
    String where,
  ) {
    for (final key in json.keys) {
      if (!known.contains(key)) {
        throw AuditUsageError('"$key" is not known in $where');
      }
    }
  }

  static Set<String> _texts(Object? json, String what) => json == null
      ? const {}
      : json is List && json.every((each) => each is String)
      ? json.cast<String>().toSet()
      : throw AuditUsageError('$what is not a list of texts');
}
