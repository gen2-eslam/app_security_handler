import 'dart:convert';
import 'dart:io';

import 'finding.dart';
import 'xml_reader.dart';

/// The files of the app, as the parts of the audit see them.
class AppFiles {
  AppFiles(this.root, this.results);

  /// The folder of the app, without a `/` at the end.
  final String root;
  final AuditResults results;

  /// How a path is shown: inside the app, or only its name. The folders above it say
  /// things about the computer and not about the app.
  String shown(String path) {
    final plain = path.replaceAll(r'\', '/');
    final inside = '${root.replaceAll(r'\', '/')}/';
    return plain.startsWith(inside)
        ? plain.substring(inside.length)
        : plain.split('/').last;
  }

  /// Every file below [folder] whose path [wanted] accepts. It follows no links, and
  /// does not open a folder that [skipped] accepts.
  List<String> below(
    String folder,
    bool Function(String path) wanted, {
    bool Function(String name)? skipped,
  }) {
    final found = <String>[];
    final open = [Directory(folder)];
    while (open.isNotEmpty) {
      final next = open.removeLast();
      if (!next.existsSync()) continue;
      try {
        for (final each in next.listSync(followLinks: false)) {
          final name = each.path.split(RegExp(r'[/\\]')).last;
          if (each is Directory) {
            if (skipped == null || !skipped(name)) open.add(each);
          } else if (wanted(each.path)) {
            if (each is File) {
              found.add(each.path);
            } else {
              results.problems.add(
                '${shown(each.path)} is a link and was not read',
              );
            }
          }
        }
      } on FileSystemException {
        results.problems.add('${shown(next.path)} could not be listed');
      }
    }
    return found..sort();
  }

  /// Null if it cannot be read, which is a problem of the audit then.
  XmlElement? xml(String path) {
    try {
      final bytes = File(path).readAsBytesSync();
      if (bytes.length > 6 && String.fromCharCodes(bytes, 0, 6) == 'bplist') {
        results.problems.add(
          '${shown(path)} could not be read: it is a binary plist. '
          'Convert a copy with plutil -convert xml1.',
        );
        return null;
      }
      return readXml(bytes);
    } on XmlError catch (error) {
      results.problems.add('${shown(path)} could not be read: $error');
    } on FileSystemException {
      results.problems.add('${shown(path)} could not be read');
    }
    return null;
  }

  String? text(String path) {
    try {
      return utf8.decode(File(path).readAsBytesSync(), allowMalformed: true);
    } on FileSystemException {
      results.problems.add('${shown(path)} could not be read');
      return null;
    }
  }
}
