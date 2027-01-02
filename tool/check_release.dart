// Builds a release APK for your users, and fails if it must not reach them:
//
//   dart tool/check_release.dart --certificate <SHA-256> -- <flutter build options>
//
// `--package <name>` also compares the package name. It looks for the native library
// of this package too: without it, several checks are only `unknown`.
//
// With `--apk <file>` it checks an APK that is already built. What its
// SECURITY_MODE was cannot be seen in there, so use it only as an extra check.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// What is wrong with the options for `flutter build`.
///
/// [readFile] reads the files of `--dart-define-from-file`.
List<String> buildProblems(
  List<String> options,
  String Function(String path) readFile,
) {
  const fromFile = '--dart-define-from-file';
  final problems = <String>[];
  for (final (index, option) in options.indexed) {
    if (option == '--debug' || option == '--profile') {
      problems.add('$option is not a release build');
    }
    // However it is written, also as an option of its own after --dart-define.
    final mode = RegExp('SECURITY_MODE=(.*)').firstMatch(option)?.group(1);
    if (mode != null && mode != 'production') {
      problems.add('SECURITY_MODE is "$mode"');
    }
    final path = option.startsWith('$fromFile=')
        ? option.substring(fromFile.length + 1)
        : option == fromFile && index + 1 < options.length
        ? options[index + 1]
        : null;
    if (path == null) continue;
    try {
      final mode = _modeIn(readFile(path));
      if (mode != null && mode != 'production') {
        problems.add('SECURITY_MODE is "$mode" in $path');
      }
    } on Exception {
      problems.add('$path cannot be read');
    }
  }
  return problems;
}

String? _modeIn(String file) {
  if (file.trimLeft().startsWith('{')) {
    return (jsonDecode(file) as Map)['SECURITY_MODE']?.toString();
  }
  return RegExp(
    r'''^\s*SECURITY_MODE\s*=\s*["']?([^"'\s#]*)''',
    multiLine: true,
  ).allMatches(file).lastOrNull?.group(1);
}

/// What is wrong with an APK, from the answers of `apksigner verify --print-certs`
/// and `aapt2 dump badging`, and from the names of its [files].
List<String> apkProblems({
  required String signers,
  required String badging,
  required String certificate,
  required List<String> files,
  String? package,
}) {
  final found = {
    for (final match in RegExp(
      r'certificate SHA-256 digest: ([0-9a-fA-F]{64})',
    ).allMatches(signers))
      match.group(1)!.toLowerCase(),
  };
  final name = RegExp("package: name='([^']*)'").firstMatch(badging)?.group(1);
  final libraries = {
    for (final file in files)
      if (RegExp(r'^lib/([^/]+)/([^/]+\.so)$').firstMatch(file)
          case final match?)
        (match.group(1)!, match.group(2)!),
  };
  final abis = {for (final (abi, _) in libraries) abi};
  return [
    if (found.isEmpty) 'It is not signed',
    if (signers.contains('CN=Android Debug')) 'It is signed with a debug key',
    if (found.any((each) => each != normalized(certificate)))
      'It is signed with another certificate',
    if (name == null)
      'Its manifest cannot be read'
    else if (package != null && name != package)
      'Its package name is $name',
    if (abis.isEmpty) 'It has no native libraries',
    for (final abi in abis)
      for (final library in _requiredLibraries)
        if (!libraries.contains((abi, library))) 'It has no $library for $abi',
    if (badging.contains('application-debuggable')) 'It is debuggable',
  ];
}

/// The checks in C++, and the engine and code of Flutter.
const _requiredLibraries = [
  'libapp_security_handler.so',
  'libflutter.so',
  'libapp.so',
];

/// The names of the files in an APK, which is a ZIP. Empty if it cannot be read.
List<String> filesIn(Uint8List apk) {
  final data = ByteData.sublistView(apk);
  int at(int offset, int size) => size == 2
      ? data.getUint16(offset, Endian.little)
      : data.getUint32(offset, Endian.little);
  // The end of the list of files, before a comment of at most 65535 bytes.
  for (var end = apk.length - 22; end >= 0; end--) {
    if (at(end, 4) != 0x06054b50) continue;
    final names = <String>[];
    var entry = at(end + 16, 4);
    for (var left = at(end + 10, 2); left > 0; left--) {
      if (entry + 46 > end || at(entry, 4) != 0x02014b50) return const [];
      final length = at(entry + 28, 2);
      if (entry + 46 + length > end) return const [];
      names.add(
        utf8.decode(
          apk.sublist(entry + 46, entry + 46 + length),
          allowMalformed: true,
        ),
      );
      entry += 46 + length + at(entry + 30, 2) + at(entry + 32, 2);
    }
    return names;
  }
  return const [];
}

/// As `keytool` and the Play Console write it, or without the colons.
String normalized(String certificate) =>
    certificate.replaceAll(':', '').toLowerCase();

Future<void> main(List<String> arguments) async {
  final end = arguments.indexOf('--');
  final own = end < 0 ? arguments : arguments.sublist(0, end);
  final options = end < 0 ? <String>[] : arguments.sublist(end + 1);
  String? valueOf(String name) {
    final index = own.indexOf(name);
    return index < 0 || index + 1 >= own.length ? null : own[index + 1];
  }

  final certificate = valueOf('--certificate');
  if (certificate == null ||
      !RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized(certificate))) {
    _fail(['Give the SHA-256 of your release certificate: --certificate']);
  }
  final problems = buildProblems(
    options,
    (path) => File(path).readAsStringSync(),
  );
  if (problems.isNotEmpty) _fail(problems);

  final given = valueOf('--apk');
  final apks = given != null ? [File(given)] : await _build(options);
  if (apks.isEmpty) _fail(['There is no new APK']);
  for (final apk in apks) {
    final found = apkProblems(
      signers: _run('apksigner', ['verify', '--print-certs', apk.path]),
      badging: _run('aapt2', ['dump', 'badging', apk.path]),
      certificate: certificate,
      files: filesIn(apk.readAsBytesSync()),
      package: valueOf('--package'),
    );
    if (found.isNotEmpty) {
      _fail([for (final each in found) '${apk.path}: $each']);
    }
    stdout.writeln('${apk.path}: ready for your users');
  }
  if (given != null) stdout.writeln('Its SECURITY_MODE was not checked.');
}

Future<List<File>> _build(List<String> options) async {
  // The time of a file has no milliseconds on some systems.
  final start = DateTime.now().subtract(const Duration(seconds: 1));
  final build = await Process.start(
    'flutter',
    ['build', 'apk', '--release', ...options],
    mode: ProcessStartMode.inheritStdio,
    runInShell: Platform.isWindows,
  );
  if (await build.exitCode != 0) _fail(['The build failed']);
  final folder = Directory('build/app/outputs/flutter-apk');
  return [
    if (folder.existsSync())
      for (final file in folder.listSync().whereType<File>())
        if (file.path.endsWith('.apk') &&
            file.lastModifiedSync().isAfter(start))
          file,
  ];
}

/// Runs the newest version of a tool of the Android SDK. Empty if it fails.
String _run(String tool, List<String> arguments) {
  final sdk =
      Platform.environment['ANDROID_HOME'] ??
      Platform.environment['ANDROID_SDK_ROOT'];
  final folder = Directory('$sdk/build-tools');
  if (sdk == null || !folder.existsSync()) {
    _fail(['Set ANDROID_HOME to an Android SDK with build-tools']);
  }
  int major(Directory version) =>
      int.tryParse(
        version.uri.pathSegments.reversed.elementAt(1).split('.').first,
      ) ??
      0;
  final versions = folder.listSync().whereType<Directory>().toList()
    ..sort((a, b) => major(a).compareTo(major(b)));
  if (versions.isEmpty) _fail(['There are no build-tools in $sdk']);
  final suffix = !Platform.isWindows
      ? ''
      : tool == 'apksigner'
      ? '.bat'
      : '.exe';
  final result = Process.runSync(
    '${versions.last.path}/$tool$suffix',
    arguments,
    runInShell: Platform.isWindows,
  );
  return result.exitCode == 0 ? '${result.stdout}' : '';
}

Never _fail(List<String> problems) {
  problems.forEach(stderr.writeln);
  exit(1);
}
