import 'dart:convert';
import 'dart:io';

import 'android_audit.dart';
import 'android_inputs.dart';
import 'app_files.dart';
import 'audit_config.dart';
import 'finding.dart';
import 'ios_audit.dart';
import 'rules.dart';
import 'source_audit.dart';

const _usage = '''
Checks the settings of the app in this folder. It changes nothing and sends nothing.

  dart run app_security_handler:audit [options]

  --platform <name>      android, ios or all (default)
  --manifest <file>      the final AndroidManifest.xml, if it is not found
  --apk <file>           read an APK instead, with aapt2 from ANDROID_HOME
  --config <file>        default: security_audit.json, if it is there
  --fail-on <severity>   info, low, medium (default) or high
  --fail-on-heuristics   also fail because of a search in the source code
  --json                 write JSON
  --output <file>        write the report to a file
  --help

Exit code: 0 nothing to fail for, 1 confirmed findings, 2 wrong options or not
everything could be read.''';

/// Runs the audit on [root] and returns the exit code.
int runAudit(
  List<String> arguments, {
  required StringSink out,
  required StringSink err,
  String? root,
}) {
  try {
    final options = _Options.parse(arguments);
    if (options.isHelp) {
      out.writeln(_usage);
      return 0;
    }
    return _run(options, out, root ?? Directory.current.path);
  } on AuditUsageError catch (error) {
    err.writeln(error);
    return 2;
  }
}

class _Options {
  final values = <String, String>{};
  final flags = <String>{};

  bool get isHelp => flags.contains('--help');

  static _Options parse(List<String> arguments) {
    const named = {
      '--platform',
      '--manifest',
      '--apk',
      '--config',
      '--fail-on',
      '--output',
    };
    const switches = {'--json', '--fail-on-heuristics', '--help'};
    final result = _Options();
    for (var index = 0; index < arguments.length; index++) {
      final [name, ...rest] = arguments[index].split('=');
      if (switches.contains(name) && rest.isEmpty) {
        result.flags.add(name);
      } else if (!named.contains(name)) {
        throw AuditUsageError('The option $name is not known. See --help');
      } else {
        final value = rest.isNotEmpty
            ? rest.join('=')
            : ++index < arguments.length
            ? arguments[index]
            : '';
        if (value.isEmpty || value.startsWith('--')) {
          throw AuditUsageError('$name has no value');
        }
        if (result.values.containsKey(name)) {
          throw AuditUsageError('$name is there twice');
        }
        result.values[name] = value;
      }
    }
    return result;
  }
}

int _run(_Options options, StringSink out, String root) {
  final platform = options.values['--platform'] ?? 'all';
  if (!const {'android', 'ios', 'all'}.contains(platform)) {
    throw const AuditUsageError('--platform is android, ios or all');
  }
  final manifest = options.values['--manifest'];
  final apk = options.values['--apk'];
  if (manifest != null && apk != null) {
    throw const AuditUsageError('Use --manifest or --apk, and not both');
  }
  if (platform == 'ios' && (manifest ?? apk) != null) {
    throw const AuditUsageError('--manifest and --apk are for Android');
  }
  if (!File('$root/pubspec.yaml').existsSync()) {
    throw const AuditUsageError('Run it in the folder of your app');
  }
  String inRoot(String path) => File(path).isAbsolute ? path : '$root/$path';

  final config = _config(options.values['--config'], root, inRoot);
  final failOn = switch (options.values['--fail-on']) {
    null => config.failOn,
    final name => AuditConfig.severityNamed(name),
  };
  final failOnHeuristics =
      config.failOnHeuristics || options.flags.contains('--fail-on-heuristics');

  final results = AuditResults();
  final files = AppFiles(root, results);
  final platforms = {
    for (final each in ['android', 'ios'])
      if (platform == each ||
          platform == 'all' &&
              (Directory('$root/$each').existsSync() ||
                  each == 'android' && (manifest ?? apk) != null))
        each,
  };
  if (platforms.isEmpty) {
    throw const AuditUsageError('There is no android and no ios folder here');
  }
  for (final each in ['android', 'ios']) {
    if (!platforms.contains(each)) results.notes.add('$each was not checked.');
  }
  if (platforms.contains('android')) {
    final input = apk != null
        ? readApk(files, inRoot(apk))
        : findAndroidInput(
            files,
            manifest: manifest == null ? null : inRoot(manifest),
          );
    if (input != null) auditAndroid(input, config, results);
  }
  if (platforms.contains('ios')) auditIos(files, config, results);
  auditSource(files, results, platforms);

  final unused = _accept(config, results, platforms);
  bool fails(Finding finding) =>
      finding.acceptedBecause == null &&
      finding.severity.index >= failOn.index &&
      (finding.confidence == Confidence.confirmed ||
          failOnHeuristics && finding.confidence == Confidence.heuristic);
  final failing = results.findings.where(fails).length;
  final code = failing > 0
      ? 1
      : results.problems.isNotEmpty
      ? 2
      : 0;

  results.findings.sort((a, b) {
    for (final order in [
      (a.acceptedBecause == null ? 0 : 1) - (b.acceptedBecause == null ? 0 : 1),
      b.severity.index - a.severity.index,
      a.confidence.index - b.confidence.index,
      a.id.compareTo(b.id),
      a.subject.compareTo(b.subject),
      (a.line ?? 0) - (b.line ?? 0),
    ]) {
      if (order != 0) return order;
    }
    return 0;
  });
  final report = _Report(results, unused, failOn, failing, code);
  final text = options.flags.contains('--json')
      ? const JsonEncoder.withIndent('  ').convert(report.toJson())
      : report.toText();
  final output = options.values['--output'];
  if (output == null) {
    out.writeln(text);
  } else {
    try {
      File(inRoot(output)).writeAsStringSync('$text\n');
    } on FileSystemException {
      throw const AuditUsageError('The file of --output cannot be written');
    }
    out.writeln(report.summary);
  }
  return code;
}

AuditConfig _config(
  String? named,
  String root,
  String Function(String path) inRoot,
) {
  final file = File(
    named == null ? '$root/security_audit.json' : inRoot(named),
  );
  if (named == null && !file.existsSync()) return AuditConfig();
  final String text;
  try {
    text = file.readAsStringSync();
  } on FileSystemException {
    throw const AuditUsageError('The config cannot be read');
  }
  return AuditConfig.parse(text);
}

/// Marks what the config accepts, and returns what it names for nothing.
List<String> _accept(
  AuditConfig config,
  AuditResults results,
  Set<String> platforms,
) {
  final exported = <String>{};
  for (final finding in results.findings) {
    final entries = config.accepted.where(
      (each) => each.id == finding.id && each.subject == finding.subject,
    );
    for (final entry in entries) {
      entry.used = true;
      finding.acceptedBecause = entry.reason;
    }
    if ((finding.id.startsWith('android.exported.') ||
            finding.id.startsWith('android.entry_point.')) &&
        config.expectedExported.contains(finding.subject)) {
      exported.add(finding.subject);
      finding.acceptedBecause ??= 'It is in expectedExported';
    }
  }
  return [
    for (final each in config.accepted)
      // What was not checked can still be needed.
      if (!each.used &&
          (platformOf(each.id) == 'source' ||
              platforms.contains(platformOf(each.id))))
        '${each.id} for ${each.subject}',
    if (platforms.contains('android'))
      for (final each in config.expectedExported.difference(exported))
        'expectedExported: $each',
  ];
}

class _Report {
  _Report(this.results, this.unused, this.failOn, this.failing, this.exitCode);

  final AuditResults results;
  final List<String> unused;
  final Severity failOn;
  final int failing;
  final int exitCode;

  List<String> get problems => results.problems.toSet().toList();
  bool get isComplete => results.problems.isEmpty;

  int _open(Confidence confidence) => results.findings
      .where(
        (each) => each.acceptedBecause == null && each.confidence == confidence,
      )
      .length;

  int get _accepted =>
      results.findings.where((each) => each.acceptedBecause != null).length;

  String get summary =>
      '${_open(Confidence.confirmed)} confirmed, '
      '${_open(Confidence.review)} to review, '
      '${_open(Confidence.heuristic)} heuristic, $_accepted accepted. '
      '${failing > 0
          ? 'Failed: $failing at ${failOn.name} or above.'
          : isComplete
          ? 'Nothing to fail for at ${failOn.name} or above.'
          : 'No finding fails, but the audit is not complete.'}'
      '${failing > 0 && !isComplete ? ' The audit is not complete.' : ''}';

  Map<String, Object?> toJson() => {
    'formatVersion': 1,
    'complete': isComplete,
    'exitCode': exitCode,
    'failOn': failOn.name,
    'summary': {
      'failing': failing,
      for (final each in Confidence.values) each.name: _open(each),
      'accepted': _accepted,
    },
    'inputs': results.inputs,
    'problems': problems,
    'notes': results.notes,
    'findings': results.findings,
    'unusedAcceptances': unused,
  };

  String toText() {
    final text = StringBuffer();
    void section(String title, List<String> lines) {
      if (lines.isEmpty) return;
      text.writeln('$title:');
      lines.map((each) => '  $each').forEach(text.writeln);
      text.writeln();
    }

    section('Read', results.inputs);
    section('NOT COMPLETE', problems);
    section('Notes', results.notes);
    for (final each in results.findings) {
      final status = each.acceptedBecause == null ? '' : ', accepted';
      text
        ..writeln(
          '[${each.severity.name}, ${each.confidence.name}$status] ${each.id}',
        )
        ..writeln('  ${each.rule.title}: ${each.subject}')
        ..writeAll([
          if (each.file != null)
            '  ${each.file}${each.line == null ? '' : ':${each.line}'}\n',
          if (each.addedBy != null) '  added by ${each.addedBy}\n',
          if (each.detail != null) '  ${each.detail}\n',
        ])
        ..writeln(
          each.acceptedBecause == null
              ? '  Fix: ${each.rule.fix}\n  ${each.rule.reference}'
              : '  Accepted: ${each.acceptedBecause}',
        )
        ..writeln();
    }
    section('In the config, but not needed', unused);
    text.write(summary);
    return text.toString();
  }
}
