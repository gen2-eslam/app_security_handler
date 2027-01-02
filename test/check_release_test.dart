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
  List<String> apk({String? signers, String badging = "package: name='a'"}) =>
      apkProblems(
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
}
