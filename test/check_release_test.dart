import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import '../tool/check_release.dart';

void main() {
  List<String> check(List<String> options, [String file = '']) =>
      buildProblems(options, (_) => file);

  test('a build for users passes', () {
    expect(check([]), isEmpty);
    expect(check(['--dart-define=SECURITY_MODE=production']), isEmpty);
    expect(check(['--dart-define=API=https://example.test']), isEmpty);
    const file = ['--dart-define-from-file=env'];
    expect(check(file, '{"API": "x"}'), isEmpty);
    expect(check(file, 'SECURITY_MODE=production\n'), isEmpty);
  });

  test('a build for testers fails, however it is asked for', () {
    for (final options in [
      ['--dart-define=SECURITY_MODE=testing'],
      ['--dart-define', 'SECURITY_MODE=testing'],
      ['--dart-define=SECURITY_MODE=production', '-DSECURITY_MODE=testing'],
      ['--dart-define=SECURITY_MODE=typo'],
      ['--debug'],
      ['--profile'],
    ]) {
      expect(check(options), hasLength(1), reason: '$options');
    }
    for (final file in [
      '{"SECURITY_MODE": "testing"}',
      'API=x\nSECURITY_MODE = "testing" # for now',
      '{not json',
    ]) {
      expect(check(['--dart-define-from-file=env'], file), hasLength(1));
      expect(check(['--dart-define-from-file', 'env'], file), hasLength(1));
    }
  });

  // Made up. No key belongs to them.
  final certificate = 'ab' * 32;
  String signer(String name, String hash) =>
      'Signer #1 certificate DN: CN=$name\n'
      'Signer #1 certificate SHA-256 digest: $hash\n';
  const libraries = [
    'lib/arm64-v8a/libapp.so',
    'lib/arm64-v8a/libapp_security_handler.so',
    'lib/arm64-v8a/libflutter.so',
  ];
  List<String> apk({
    String? signers,
    String badging = "package: name='a'",
    List<String> files = libraries,
    String? package,
  }) => apkProblems(
    files: files,
    package: package,
    signers: signers ?? signer('Shop', certificate),
    badging: badging,
    certificate: List.filled(32, 'AB').join(':'),
  );

  test('an APK must have the right certificate and allow no debugger', () {
    expect(apk(), isEmpty);
    expect(apk(signers: ''), ['It is not signed']);
    expect(apk(signers: signer('Shop', 'cd' * 32)), hasLength(1));
    expect(apk(signers: signer('Android Debug', certificate)), hasLength(1));
    expect(apk(badging: ''), hasLength(1));
    expect(apk(badging: "package: name='a'\napplication-debuggable"), [
      'It is debuggable',
    ]);
  });

  test('an APK must have the package name that you give', () {
    expect(apk(package: 'a'), isEmpty);
    expect(apk(package: 'b'), ['Its package name is a']);
  });

  test('an APK must have the native library for each processor', () {
    expect(apk(files: const []), ['It has no native libraries']);
    expect(
      apk(
        files: [
          ...libraries,
          'lib/x86_64/libapp.so',
          'lib/x86_64/libflutter.so',
          'assets/lib/x86/other.so',
        ],
      ),
      ['It has no libapp_security_handler.so for x86_64'],
    );
  });

  test('reads the names of the files in an APK', () {
    Uint8List zip(List<String> names, {String comment = ''}) {
      final list = BytesBuilder();
      for (final name in names) {
        final header = ByteData(46)
          ..setUint32(0, 0x02014b50, Endian.little)
          ..setUint16(28, name.length, Endian.little)
          ..setUint16(30, 3, Endian.little);
        list
          ..add(header.buffer.asUint8List())
          ..add(utf8.encode(name))
          ..add([1, 2, 3]);
      }
      final end = ByteData(22)
        ..setUint32(0, 0x06054b50, Endian.little)
        ..setUint16(10, names.length, Endian.little)
        ..setUint32(16, 5, Endian.little)
        ..setUint16(20, comment.length, Endian.little);
      return (BytesBuilder()
            ..add([0, 0, 0, 0, 0])
            ..add(list.toBytes())
            ..add(end.buffer.asUint8List())
            ..add(utf8.encode(comment)))
          .toBytes();
    }

    expect(filesIn(zip(libraries)), libraries);
    expect(filesIn(zip(libraries, comment: 'made by')), libraries);
    expect(filesIn(Uint8List(0)), isEmpty);
    expect(filesIn(Uint8List(100)), isEmpty);
    final broken = zip(libraries)..[5] = 0;
    expect(filesIn(broken), isEmpty);
  });
}
