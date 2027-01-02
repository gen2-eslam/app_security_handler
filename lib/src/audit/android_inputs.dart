import 'dart:convert';
import 'dart:io';

import 'app_files.dart';
import 'audit_config.dart';
import 'xml_reader.dart';

/// Finds the files and values that a manifest names, such as `@xml/file_paths`.
abstract class AndroidResources {
  /// Every version of an XML file, with the path to show. Empty if it is not found.
  List<(XmlElement, String)> xml(String reference);

  /// Every version of a value, such as the one for the night. Empty if it is not found.
  List<String> values(String reference);
}

class AndroidInput {
  AndroidInput({
    required this.manifest,
    required this.file,
    required this.resources,
    required this.isMerged,
    this.addedBy = const {},
  });

  final XmlElement manifest;
  final String file;
  final AndroidResources resources;

  /// False for the manifest in the source, which does not have the parts of packages.
  final bool isMerged;

  /// The package of each `activity#name`, if a library added it.
  final Map<String, String> addedBy;
}

/// Finds the final manifest of a release build, or the source manifest without one.
/// Null if neither is there or readable.
AndroidInput? findAndroidInput(AppFiles files, {String? manifest}) {
  final results = files.results;
  if (manifest != null) {
    final root = files.xml(manifest);
    if (root == null) return null;
    final variant = _variantOf(manifest) ?? 'release';
    // A path that the person names is the final one, unless it is in the source.
    final isMerged = !RegExp(r'/src/[^/]+/AndroidManifest\.xml$')
        .hasMatch(manifest.replaceAll(r'\', '/'));
    return AndroidInput(
      manifest: isMerged ? root : _withoutRemoved(root),
      file: files.shown(manifest),
      resources: SourceResources(files, variant),
      isMerged: isMerged,
      addedBy: _addedBy(files, variant),
    );
  }

  final merged = _mergedManifests(files);
  if (merged.length > 1) {
    throw AuditUsageError(
      'There is more than one release build. Name one with --manifest:\n'
      '${merged.values.map((each) => '  ${files.shown(each)}').join('\n')}',
    );
  }
  if (merged.isNotEmpty) {
    final MapEntry(key: variant, value: path) = merged.entries.single;
    final root = files.xml(path);
    if (root == null) return null;
    if (_isOlder(files, path)) {
      results.notes.add(
        'The Android build is older than the manifest or the packages of the app. '
        'Build it again if you changed them.',
      );
    }
    return AndroidInput(
      manifest: root,
      file: files.shown(path),
      resources: SourceResources(files, variant),
      isMerged: true,
      addedBy: _addedBy(files, variant),
    );
  }

  final source = '${files.root}/android/app/src/main/AndroidManifest.xml';
  if (!File(source).existsSync()) {
    results.problems.add('There is no manifest of an Android app');
    return null;
  }
  final root = files.xml(source);
  if (root == null) return null;
  return AndroidInput(
    manifest: _withoutRemoved(root),
    file: files.shown(source),
    resources: SourceResources(files, 'release'),
    isMerged: false,
  );
}

/// The newest final manifest of each release variant.
///
/// Older versions of the Android Gradle plugin have no folder for the task.
Map<String, String> _mergedManifests(AppFiles files) {
  for (final build in ['build/app', 'android/app/build']) {
    for (final kind in [
      'merged_manifests',
      'merged_manifest',
      'packaged_manifests',
    ]) {
      final found = <String, String>{};
      final paths = files.below(
        '${files.root}/$build/intermediates/$kind',
        (path) =>
            path.endsWith('AndroidManifest.xml') &&
            // The same manifest with what assetlinks.json needs.
            !path.contains('AppLinkSettings'),
      );
      for (final path in paths) {
        final variant = _variantOf(path);
        if (variant == null || !variant.toLowerCase().endsWith('release')) {
          continue;
        }
        final other = found[variant];
        if (other == null ||
            File(path)
                .lastModifiedSync()
                .isAfter(File(other).lastModifiedSync())) {
          found[variant] = path;
        }
      }
      if (found.isNotEmpty) return found;
    }
  }
  return const {};
}

String? _variantOf(String path) =>
    RegExp(r'/(?:merged|packaged)_manifests?/([^/]+)/')
        .firstMatch(path.replaceAll(r'\', '/'))
        ?.group(1);

bool _isOlder(AppFiles files, String manifest) {
  final built = File(manifest).lastModifiedSync();
  final sources = [
    '${files.root}/pubspec.lock',
    ...files.below(
      '${files.root}/android/app/src',
      (path) => path.endsWith('AndroidManifest.xml'),
    ),
  ];
  return sources.any((each) {
    final file = File(each);
    return file.existsSync() && file.lastModifiedSync().isAfter(built);
  });
}

/// Without what the merger would remove. What it adds is missing either way.
XmlElement _withoutRemoved(XmlElement element) {
  element.children.removeWhere((each) => each['tools:node'] == 'remove');
  element.children.forEach(_withoutRemoved);
  return element;
}

Map<String, String> _addedBy(AppFiles files, String variant) {
  final name = variant
      .replaceAllMapped(RegExp('[A-Z]'), (match) => '-${match[0]}')
      .toLowerCase();
  for (final build in ['build/app', 'android/app/build']) {
    final report = File(
      '${files.root}/$build/outputs/logs/manifest-merger-$name-report.txt',
    );
    if (!report.existsSync()) continue;
    return readMergerReport(files.text(report.path) ?? '');
  }
  return const {};
}

/// Which library added each element, such as `receiver#com.example.Receiver`, from the
/// report of the manifest merger. What the app added itself is not in it.
Map<String, String> readMergerReport(String report) {
  final result = <String, String>{};
  final added = RegExp(r'^ADDED from \[([^\]]+)\]');
  String? element;
  for (final line in const LineSplitter().convert(report)) {
    if (RegExp(r'^[a-z][a-z0-9-]*#\S+$').hasMatch(line)) {
      element = line;
    } else if (line.startsWith('ADDED') && element != null) {
      final library = added.firstMatch(line)?.group(1);
      if (library != null) result.putIfAbsent(element, () => library);
      element = null;
    }
  }
  return result;
}

/// The resources in the folders of the app and of its Flutter packages. What a library
/// from Maven has is not there.
class SourceResources implements AndroidResources {
  SourceResources(this._files, String variant) {
    final source = '${_files.root}/android/app/src';
    final flavor = variant.toLowerCase().endsWith('release')
        ? variant.substring(0, variant.length - 'release'.length)
        : '';
    _folders = [
      '$source/$variant/res',
      '$source/release/res',
      if (flavor.isNotEmpty) '$source/$flavor/res',
      '$source/main/res',
      '${_files.root}/build/app/generated/res/resValues/$variant',
    ];
  }

  final AppFiles _files;
  late final List<String> _folders;
  late final List<String> _packages = _packageFolders();

  static final _reference = RegExp(r'^@(?:[\w.]+:)?(\w+)/([\w.]+)$');

  @override
  List<(XmlElement, String)> xml(String reference) {
    final match = _reference.firstMatch(reference);
    if (match == null || match[1] != 'xml') return const [];
    return _search((folder) {
      return [
        for (final path in _files.below(
          folder,
          (path) => RegExp(
            '[/\\\\]xml(-[^/\\\\]+)?[/\\\\]${RegExp.escape(match[2]!)}\\.xml\$',
          ).hasMatch(path),
        ))
          if (_files.xml(path) case final root?) (root, _files.shown(path)),
      ];
    });
  }

  @override
  List<String> values(String reference) {
    final match = _reference.firstMatch(reference);
    if (match == null) return const [];
    return _search((folder) {
      return [
        for (final path in _files.below(
          folder,
          (path) =>
              RegExp(r'[/\\]values(-[^/\\]+)?[/\\][^/\\]+\.xml$')
                  .hasMatch(path),
        ))
          for (final element in _files.xml(path)?.children ?? <XmlElement>[])
            if (element['name'] == match[2] &&
                (element.name == match[1] || element['type'] == match[1]))
              element.text.trim(),
      ];
    });
  }

  /// From the first folder that has any, as the merger of Android does it.
  List<T> _search<T>(List<T> Function(String folder) find) {
    for (final folder in [..._folders, ..._packages]) {
      final found = find(folder);
      if (found.isNotEmpty) return found;
    }
    return const [];
  }

  List<String> _packageFolders() {
    final file = File('${_files.root}/.dart_tool/package_config.json');
    if (!file.existsSync()) return const [];
    try {
      final json = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
      final folders = <String>[];
      for (final package in json['packages']! as List) {
        final root = (package as Map)['rootUri'] as String;
        final uri = file.uri.resolve(root.endsWith('/') ? root : '$root/');
        folders.add(uri.resolve('android/src/main/res').toFilePath());
      }
      return folders.where((each) => Directory(each).existsSync()).toList();
    } on Object {
      _files.results.problems.add(
        '.dart_tool/package_config.json could not be read',
      );
      return const [];
    }
  }
}

/// Reads the manifest of an APK with `aapt2` of the Android SDK.
AndroidInput? readApk(AppFiles files, String apk) {
  if (!File(apk).existsSync()) {
    files.results.problems.add('${files.shown(apk)} could not be read');
    return null;
  }
  String dump(List<String> arguments) {
    final result = Process.runSync(
      _aapt2(),
      ['dump', ...arguments, apk],
      stdoutEncoding: utf8,
      stderrEncoding: utf8,
    );
    return result.exitCode == 0 ? '${result.stdout}' : '';
  }

  final root = readXmlTree(dump(['xmltree', '--file', 'AndroidManifest.xml']));
  if (root == null) {
    files.results.problems.add(
      'aapt2 could not read the manifest of ${files.shown(apk)}',
    );
    return null;
  }
  return AndroidInput(
    manifest: root,
    file: '${files.shown(apk)}:AndroidManifest.xml',
    resources: ApkResources(
      dump(['resources']),
      (path) => readXmlTree(dump(['xmltree', '--file', path])),
    ),
    isMerged: true,
  );
}

/// The newest `aapt2`, found as tool/check_release.dart does.
String _aapt2() {
  final sdk =
      Platform.environment['ANDROID_HOME'] ??
      Platform.environment['ANDROID_SDK_ROOT'];
  final folder = Directory('$sdk/build-tools');
  if (sdk == null || !folder.existsSync()) {
    throw const AuditUsageError(
      'For --apk, set ANDROID_HOME to an Android SDK with build-tools',
    );
  }
  int major(Directory version) =>
      int.tryParse(
        version.path.split(RegExp(r'[/\\]')).last.split('.').first,
      ) ??
      0;
  final versions = folder.listSync().whereType<Directory>().toList()
    ..sort((a, b) => major(a).compareTo(major(b)));
  final tool = versions.isEmpty
      ? null
      : File('${versions.last.path}/aapt2${Platform.isWindows ? '.exe' : ''}');
  if (tool == null || !tool.existsSync()) {
    throw const AuditUsageError('There is no aapt2 in ANDROID_HOME');
  }
  return tool.path;
}

/// The elements in an answer of `aapt2 dump xmltree`. Null if there are none.
XmlElement? readXmlTree(String dump) {
  final line = RegExp(r'^( *)E: (\S+) \(line=(\d+)\)');
  final attribute = RegExp(
    r'^ *A: (?:(\S*/apk/res/android):)?([\w.\-]+)(?:\(0x[0-9a-f]+\))?=(.*)$',
  );
  XmlElement? root;
  final open = <(int, XmlElement)>[];
  for (final each in const LineSplitter().convert(dump)) {
    if (line.firstMatch(each) case final match?) {
      final depth = match[1]!.length;
      final element = XmlElement(match[2]!, int.parse(match[3]!));
      while (open.isNotEmpty && open.last.$1 >= depth) {
        open.removeLast();
      }
      if (open.isNotEmpty) open.last.$2.children.add(element);
      root ??= element;
      open.add((depth, element));
    } else if (attribute.firstMatch(each) case final match?) {
      if (open.isEmpty) continue;
      final name = match[1] == null ? match[2]! : 'android:${match[2]}';
      open.last.$2.attributes[name] = _treeValue(match[3]!);
    } else if (each.trimLeft().startsWith("T: '") && open.isNotEmpty) {
      final text = each.trimLeft().substring(4);
      open.last.$2.addText(
        text.endsWith("'") ? text.substring(0, text.length - 1) : text,
      );
    }
  }
  return root;
}

String _treeValue(String value) {
  final raw = RegExp(r'^".*" \(Raw: "(.*)"\)$').firstMatch(value);
  if (raw != null) return raw[1]!;
  final typed = RegExp(r'^\(type 0x[0-9a-f]+\)(.*)$').firstMatch(value);
  if (typed != null) return typed[1]!;
  return value.length > 1 && value.startsWith('"') && value.endsWith('"')
      ? value.substring(1, value.length - 1)
      : value;
}

/// The resources in an APK. Its names may be short, so a number finds them.
class ApkResources implements AndroidResources {
  ApkResources(String dump, this._read) {
    final resource = RegExp(r'^ *resource (0x[0-9a-f]+) ');
    final value = RegExp(r'^ *\([^)]*\) (.*)$');
    List<String>? current;
    for (final line in const LineSplitter().convert(dump)) {
      if (resource.firstMatch(line) case final match?) {
        current = _values['@${match[1]}'] = [];
      } else if (value.firstMatch(line) case final match?) {
        current?.add(match[1]!);
      }
    }
  }

  final XmlElement? Function(String path) _read;
  final _values = <String, List<String>>{};

  @override
  List<(XmlElement, String)> xml(String reference) => [
    for (final value in _values[reference] ?? const <String>[])
      if (RegExp(r'^\(file\) (\S+)').firstMatch(value)?.group(1)
          case final path?)
        if (_read(path) case final root?) (root, path),
  ];

  @override
  List<String> values(String reference) => [
    for (final value in _values[reference] ?? const <String>[])
      if (!value.startsWith('(file)')) _treeValue(value),
  ];
}
