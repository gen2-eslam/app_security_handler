// Runs scenarios.json on a device where run.sh installed the two lab apps.
// ignore_for_file: avoid_print

import 'dart:convert';
import 'dart:io';

const _protected = 'com.appsecurity.lab.protected';
const _companion = 'com.appsecurity.lab.companion';

typedef Json = Map<String, Object?>;

late final String _serial;

Future<String> _shell(String command) async {
  final result = await Process.run('adb', ['-s', _serial, 'shell', command]);
  return '${result.stdout}'.trim();
}

Future<void> main(List<String> arguments) async {
  _serial = arguments.first;
  final lab = File.fromUri(Platform.script).parent.path;
  final scenarios =
      ((jsonDecode(File('$lab/scenarios.json').readAsStringSync())
                  as Json)['scenarios']!
              as List)
          .cast<Json>();

  final sdk = int.parse(await _shell('getprop ro.build.version.sdk'));
  final uids = {
    for (final app in [_protected, _companion]) app: await _uidOf(app),
  };
  final results = <Json>[];
  for (final scenario in scenarios) {
    final result = await _run(scenario, sdk, uids);
    results.add(result);
    print('${'${result['result']}'.padRight(13)} ${scenario['id']}');
  }
  await _stop();

  final counts = <String, int>{};
  for (final result in results) {
    counts.update('${result['result']}', (n) => n + 1, ifAbsent: () => 1);
  }
  final now = DateTime.now().toUtc().toIso8601String();
  final report = {
    'date': now,
    'android': await _shell('getprop ro.build.version.release'),
    'sdk': sdk,
    'device': await _shell('getprop ro.product.model'),
    'androidBuild': await _shell('getprop ro.build.type'),
    'appBuild': 'release, debug signature',
    'counts': counts,
    'results': results,
  };
  final file = File(
    '$lab/reports/${now.substring(0, 19).replaceAll(':', '-')}.json',
  );
  file.parent.createSync();
  file.writeAsStringSync(
    '${const JsonEncoder.withIndent(' ').convert(report)}\n',
  );
  print('$counts\n${file.path}');
  // Only "pass" is good. A scenario without an answer proves nothing.
  final isGood = counts.length == 1 && counts.containsKey('pass');
  exitCode = counts.containsKey('fail')
      ? 1
      : isGood
      ? 0
      : 2;
}

Future<String?> _uidOf(String app) async {
  final list = await _shell('pm list packages -U $app');
  return RegExp('package:${RegExp.escape(app)} uid:(\\d+)')
      .firstMatch(list)
      ?.group(1);
}

Future<void> _stop() =>
    _shell('am force-stop $_companion; am force-stop $_protected');

Future<Json> _run(Json scenario, int sdk, Map<String, String?> uids) async {
  Json result(String result, String why, [List<String> lines = const []]) => {
    'id': scenario['id'],
    'result': result,
    'why': why,
    'evidence': lines,
  };

  final minSdk = (scenario['preconditions']! as Json)['minSdk']! as int;
  if (sdk < minSdk) return result('blocked', 'needs SDK $minSdk');
  if (uids.containsValue(null)) return result('blocked', 'not installed');

  await _stop();
  final start = await _shell('date +%s.%N');
  for (final step in (scenario['steps']! as List).cast<String>()) {
    final [who, what] = step.split(':');
    final problem = switch (who) {
      'companion' => await _start('$_companion/.MainActivity', what),
      'self' => await _start(
        '$_protected/com.appsecurity.lab.target.SelfActivity',
        what,
      ),
      _ => await Future.delayed(
        Duration(milliseconds: int.parse(what)),
        () => null,
      ),
    };
    if (problem != null) return result('blocked', problem);
  }

  final expected = scenario['expected']! as Json;
  final seen = (expected['seen']! as List).cast<Json>();
  final notSeen = (expected['notSeen']! as List).cast<Json>();
  if (seen.isEmpty) throw StateError('Silence is no result: ${scenario['id']}');

  bool isComplete(List<Json> events) => seen.every((e) => _has(events, e));
  Future<List<String>> read() => _log(start, uids.values.join(','));

  var lines = await read();
  for (var i = 0; i < 24 && !isComplete(_events(lines)); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 500));
    lines = await read();
  }
  // What must not appear could still come.
  await Future<void>.delayed(const Duration(seconds: 2));
  lines = await read();
  final events = _events(lines);

  if (lines.any((line) => line.contains('FATAL EXCEPTION'))) {
    return result('fail', 'an app crashed', lines);
  }
  for (final event in notSeen) {
    if (_has(events, event)) {
      return result('fail', 'must not appear: ${jsonEncode(event)}', lines);
    }
  }
  if (isComplete(events)) return result('pass', 'as expected', lines);
  final missing = seen.where((e) => !_has(events, e)).toList();
  // The same question with another answer is a failure. No answer is not.
  final isOther = missing.any(
    (m) => events.any(
      (e) => ['from', 'event', 'entry'].every((key) => e[key] == m[key]),
    ),
  );
  return result(
    isOther ? 'fail' : 'inconclusive',
    'missing: ${jsonEncode(missing)}',
    lines,
  );
}

/// Null, or why it did not start.
Future<String?> _start(String activity, String scenario) async {
  // -S ends the app first. Otherwise Android only shows it again if it is still there.
  final answer = await _shell(
    'am start -S -n $activity --es scenario $scenario',
  );
  return answer.contains('Error') ? 'am start: $answer' : null;
}

/// Only what the two lab apps wrote since [start]: the lines for the runner, and a crash.
Future<List<String>> _log(String start, String uids) async {
  final all = await _shell(
    'logcat -d -v raw -b main,crash --uid=$uids -T $start',
  );
  return [
    for (final line in const LineSplitter().convert(all))
      if (line.startsWith('LAB ') || line.contains('FATAL EXCEPTION')) line,
  ];
}

List<Json> _events(List<String> lines) => [
  for (final line in lines)
    if (line.startsWith('LAB ')) jsonDecode(line.substring(4)) as Json,
];

bool _has(List<Json> events, Json wanted) {
  final count = events.where((event) => _matches(event, wanted)).length;
  final times = wanted['times'] as int?;
  return times == null ? count > 0 : count == times;
}

bool _matches(Json event, Json wanted) => wanted.entries.every((entry) {
  final MapEntry(:key, :value) = entry;
  if (key == 'times') return true;
  if (key.endsWith('+') || key.endsWith('-')) {
    final actual = event[key.substring(0, key.length - 1)];
    return actual is List &&
        (value! as List).every(
          (item) => actual.contains(item) == key.endsWith('+'),
        );
  }
  final actual = event[key];
  return value is List
      ? actual is List &&
            actual.length == value.length &&
            value.every(actual.contains)
      : actual == value;
});
