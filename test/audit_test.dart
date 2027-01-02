import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:app_security_handler/src/audit/android_inputs.dart';
import 'package:app_security_handler/src/audit/audit.dart';
import 'package:app_security_handler/src/audit/rules.dart';
import 'package:app_security_handler/src/audit/source_audit.dart';
import 'package:app_security_handler/src/audit/xml_reader.dart';
import 'package:flutter_test/flutter_test.dart';

const _merged =
    'build/app/intermediates/merged_manifests/release/processReleaseManifest/'
    'AndroidManifest.xml';
const _source = 'android/app/src/main/AndroidManifest.xml';
const _res = 'android/app/src/main/res';
const _started = '''
import 'package:app_security_handler/app_security_handler.dart';
Future<void> main() => AppSecurityHandler.instance.initialize();
''';

String _fixture(String name) =>
    File('test/fixtures/audit/$name').readAsStringSync();

void main() {
  late Directory app;

  setUp(() => app = Directory.systemTemp.createTempSync('audit_test'));
  tearDown(() => app.deleteSync(recursive: true));

  void write(Map<String, String> files) => files.forEach(
    (path, text) => File('${app.path}/$path')
      ..createSync(recursive: true)
      ..writeAsStringSync(text),
  );

  void writeGood() => write({
    'pubspec.yaml': 'name: shop',
    'lib/main.dart': _started,
    _merged: _fixture('good_manifest.xml'),
    '$_res/xml/network.xml': _fixture('good_network.xml'),
    '$_res/xml/extraction.xml': _fixture('good_extraction.xml'),
    'ios/Runner/Info.plist': _fixture('good_info.plist'),
  });

  void writeBad() => write({
    'pubspec.yaml': 'name: shop',
    'lib/main.dart': _started,
    _merged: _fixture('bad_manifest.xml'),
    '$_res/xml/network.xml': _fixture('bad_network.xml'),
    '$_res/xml/extraction.xml': _fixture('bad_extraction.xml'),
    '$_res/xml/paths.xml': _fixture('bad_paths.xml'),
    '$_res/values/strings.xml':
        '<resources><string name="scheme">badapp</string></resources>',
    'ios/Runner/Info.plist': _fixture('bad_info.plist'),
    'ios/Runner/Runner.entitlements': _fixture('bad.entitlements'),
    'ios/Share/Info.plist': _fixture('extension_info.plist'),
  });

  (int, String, String) run([List<String> arguments = const []]) {
    final out = StringBuffer();
    final err = StringBuffer();
    final code = runAudit(arguments, out: out, err: err, root: app.path);
    return (code, '$out', '$err');
  }

  Map<String, Object?> json([List<String> arguments = const []]) =>
      jsonDecode(run(['--json', ...arguments]).$2) as Map<String, Object?>;

  List<Map<String, Object?>> findings([List<String> arguments = const []]) =>
      (json(arguments)['findings']! as List).cast();

  /// `id subject`, and the confidence if it is not `confirmed`.
  Set<String> found([List<String> arguments = const []]) => {
    for (final each in findings(arguments))
      '${each['id']} ${each['subject']}'
          '${each['confidence'] == 'confirmed' ? '' : ' (${each['confidence']})'}',
  };

  group('XML', () {
    XmlElement read(String text) => readXml(utf8.encode(text));

    test('reads elements, attributes, text, entities, comments and CDATA', () {
      final root = read(
        '\uFEFF<?xml version="1.0"?><!-- <no> --><!DOCTYPE plist PUBLIC "a" "b">\n'
        '<r xmlns:x="http://schemas.android.com/apk/res/android" x:name=\'1 &lt; 2\'>'
        'a&amp;b&#x41;&#66;<![CDATA[<&>]]>\n<c d="e"/></r>\n',
      );
      expect(root['android:name'], '1 < 2');
      expect(root.text, 'a&bAB<&>\n');
      expect(root.first('c')!['d'], 'e');
      expect(root.first('c')!.line, 3);
    });

    test('refuses a broken file and everything that it does not know', () {
      for (final text in [
        '',
        'text',
        '<a>',
        '<a></b>',
        '<a/><b/>',
        '<a/>text',
        '<a b=c/>',
        '<a b="1" b="2"/>',
        '<a b="1"c="2"/>',
        '<a b="<"/>',
        '<a>&unknown;</a>',
        '<a>& </a>',
        '<a>&#xD800;</a>',
        '<a>&#0;</a>',
        '<a x:b="1"/>',
        '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/hosts">]><a>&b;</a>',
        '<!DOCTYPE a [<!ENTITY b "bb">]><a/>',
        '<a><!-- </a>',
        '<a><![CDATA[</a>',
        '${'<a>' * 300}${'</a>' * 300}',
      ]) {
        expect(() => read(text), throwsA(isA<XmlError>()), reason: text);
      }
      expect(() => readXml([0xff, 0xfe, 0x3c]), throwsA(isA<XmlError>()));
    });

    test('an error has no text of the file', () {
      try {
        read('<a>\n<b secret="hunter2" secret="hunter2"/></a>');
        fail('It was read');
      } on XmlError catch (error) {
        expect('$error', isNot(contains('hunter2')));
        expect(error.line, 2);
      }
    });

    test('nothing else than its own error comes out of any input', () {
      final random = Random(7);
      const parts = [
        '<', '>', '/', '</', '/>', '<a', '</a>', '<a>', '="', '"', "'", '&', //
        '&amp;',
        '&#',
        ';',
        '<!--',
        '-->',
        '<![CDATA[',
        ']]>',
        '<?',
        '?>',
        ' ', //
        '<!DOCTYPE', '[', 'x:', 'xmlns:x="u"', 'b', '\n', 'é', '\u{1F600}', '#',
      ];
      final good = utf8.encode(_fixture('bad_manifest.xml'));
      final watch = Stopwatch()..start();
      for (var round = 0; round < 20000; round++) {
        final List<int> bytes;
        if (round.isEven) {
          bytes = utf8.encode(
            [
              for (var i = random.nextInt(30); i > 0; i--)
                parts[random.nextInt(parts.length)],
            ].join(),
          );
        } else {
          final start = random.nextInt(good.length);
          bytes = good.sublist(start, min(start + 400, good.length));
          bytes[random.nextInt(bytes.length)] = random.nextInt(256);
        }
        try {
          readXml(bytes);
        } on XmlError {
          // The only error that is allowed.
        }
      }
      expect(watch.elapsed, lessThan(const Duration(seconds: 20)));
    });

    test('a large file does not take long', () {
      final watch = Stopwatch()..start();
      read('<a>${'<b c="d">&amp;</b>\n' * 100000}</a>');
      expect(() => read('<a ${' ' * 500000}'), throwsA(isA<XmlError>()));
      expect(watch.elapsed, lessThan(const Duration(seconds: 10)));
    });
  });

  group('Android', () {
    test('finds every bad setting', () {
      writeBad();
      const name = 'com.example.bad';
      expect(found(['--platform', 'android']), {
        'android.debuggable application',
        'android.test_only application',
        'android.backup.partial_rules application',
        'android.network.user_ca base-config',
        'android.cleartext.domain old.example.com',
        'android.cleartext.domain inner.example.com',
        'android.permission.weak_definition $name.WEAK',
        'android.permission.weak_definition $name.ASKS',
        'android.permission.sensitive android.permission.READ_SMS (review)',
        'android.entry_point.launcher $name.Main (review)',
        'android.activity.task_affinity $name.Main (review)',
        'android.entry_point.deep_link $name.Links (review)',
        'android.deep_link.custom_scheme $name.Links badapp: (review)',
        'android.deep_link.http $name.Links *.example.com',
        'android.deep_link.unverified $name.Links *.example.com',
        'android.deep_link.wildcard_host $name.Links *.example.com (review)',
        'android.deep_link.any_host $name.Links *',
        'android.exported.activity $name.Open',
        'android.exported.activity $name.Implicit',
        'android.exported.activity_alias $name.Alias',
        'android.exported.receiver $name.Receiver',
        'android.exported.receiver $name.Disabled (review)',
        'android.exported.service $name.Service',
        'android.exported.service $name.Asks (review)',
        'android.exported.unknown_permission $name.Foreign (review)',
        'android.exported.provider $name.HalfOpen',
        'android.provider.grant_uri $name.Paths (review)',
        'android.provider.path_permission $name.Paths (review)',
        'android.file_provider.root_path androidx.core.content.FileProvider root-path',
        'android.file_provider.broad_path androidx.core.content.FileProvider '
            'files-path (review)',
        'android.file_provider.external_path androidx.core.content.FileProvider '
            'external-path (review)',
      });
      expect(run().$1, 1);
    });

    test('a good app passes, with its launcher to review', () {
      writeGood();
      expect(found(), {
        'android.entry_point.launcher com.example.good.Main (review)',
      });
      expect(run().$1, 0);
      expect(json()['complete'], isTrue);
    });

    test('the backup without rules, and with a value that is not known', () {
      writeGood();
      String manifest(String attributes) =>
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
          '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/>'
          '<application $attributes/></manifest>';
      void expectBackup(String attributes, String? id) {
        write({_merged: manifest(attributes)});
        expect(
          found().where((each) => each.startsWith('android.backup')),
          id == null ? isEmpty : [id],
          reason: attributes,
        );
      }

      expectBackup('', 'android.backup.unrestricted application');
      expectBackup(
        'android:allowBackup="@bool/missing"',
        'android.backup.unrestricted application (review)',
      );
      expectBackup(
        'android:allowBackup="false"',
        'android.backup.device_transfer application (review)',
      );
      expectBackup(
        'android:dataExtractionRules="@xml/extraction"',
        'android.backup.partial_rules application',
      );
      expectBackup(
        'android:dataExtractionRules="@xml/extraction" '
            'android:fullBackupContent="false"',
        'android.backup.rules application (review)',
      );
    });

    test('plain http by default, by attribute and in the config', () {
      writeGood();
      Iterable<String> http(String sdk, String attributes) {
        write({
          _merged:
              '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
              '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="$sdk"/>'
              '<application $attributes/></manifest>',
        });
        return found().where((each) => each.startsWith('android.cleartext'));
      }

      expect(http('36', ''), isEmpty);
      expect(http('27', ''), ['android.cleartext.enabled application']);
      const on = 'android:usesCleartextTraffic="true"';
      expect(http('36', on), ['android.cleartext.enabled application']);
      // The config wins on Android 7 and newer.
      const config = 'android:networkSecurityConfig="@xml/network"';
      expect(http('36', '$on $config'), isEmpty);
      write({
        '$_res/xml/network.xml':
            '<network-security-config>'
            '<base-config cleartextTrafficPermitted="true"/>'
            '</network-security-config>',
      });
      expect(http('36', config), ['android.cleartext.enabled base-config']);
    });

    test('a resource that is not found is shown, and a broken one fails', () {
      writeGood();
      File('${app.path}/$_res/xml/network.xml').deleteSync();
      expect(
        found(),
        contains(
          'android.resource.unresolved android:networkSecurityConfig (review)',
        ),
      );
      write({'$_res/xml/network.xml': '<network-security-config>'});
      final (code, text, _) = run();
      expect(code, 2);
      expect(text, contains('NOT COMPLETE'));
    });

    test('finds a resource in a Flutter package', () {
      writeGood();
      File('${app.path}/$_res/xml/network.xml').deleteSync();
      write({
        '.dart_tool/package_config.json':
            '{"packages": [{"name": "p", "rootUri": "../packages/p"}]}',
        'packages/p/android/src/main/res/xml/network.xml': _fixture(
          'bad_network.xml',
        ),
      });
      expect(found(), contains('android.network.user_ca base-config'));
    });

    test('the manifest in the source is never a clean result', () {
      writeGood();
      File('${app.path}/$_merged').deleteSync();
      write({
        _source:
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'xmlns:tools="http://schemas.android.com/tools">'
            '<application android:allowBackup="false" '
            'android:dataExtractionRules="@xml/extraction">'
            '<service android:name=".Gone" android:exported="true" '
            'tools:node="remove"/></application></manifest>',
      });
      final result = json();
      expect(result['exitCode'], 2);
      expect(result['complete'], isFalse);
      expect('${result['problems']}', contains('What your packages add'));
      expect(result['findings'], isEmpty);
      expect(run(['--manifest', _source]).$1, 2);
    });

    test('a broken, missing or wrong manifest is never a clean result', () {
      writeGood();
      for (final text in ['', '<manifest>', '<manifest/>', '<other/>']) {
        write({_merged: text});
        expect(run(['--platform', 'android']).$1, 2, reason: text);
      }
      expect(run(['--manifest', 'missing.xml']).$1, 2);
      expect(run(['--apk', 'missing.apk']).$1, 2);
    });

    test('a value or a file that it cannot know is never a clean result', () {
      (int, String) changed(Map<String, String> files) {
        writeGood();
        expect(run().$1, 0);
        write(files);
        final (code, out, _) = run();
        // Long lines are broken.
        return (code, out.replaceAll(RegExp(r'\s+'), ' '));
      }

      final manifest = _fixture('good_manifest.xml');
      for (final attribute in ['debuggable', 'testOnly']) {
        // The fixture has another name for the namespace.
        final text = manifest.replaceFirst(
          '<application',
          '<application a:$attribute="@bool/none"',
        );
        final (code, out) = changed({_merged: text});
        expect(code, 2, reason: attribute);
        expect(out, contains('android:$attribute could not be found'));
      }

      writeGood();
      File('${app.path}/$_res/xml/network.xml').deleteSync();
      expect(run().$1, 2);

      const transport =
          '<key>NSAppTransportSecurity</key><dict>'
          r'<key>NSAllowsArbitraryLoads</key><string>$(HTTP)</string></dict>';
      final (code, out) = changed({
        'ios/Other/Info.plist':
            '<plist><dict><key>CFBundlePackageType</key><string>APPL</string>'
            '$transport</dict></plist>',
      });
      expect(code, 2);
      expect(out, contains('NSAllowsArbitraryLoads has the value of an Xcode'));
      File('${app.path}/ios/Other/Info.plist').deleteSync();

      writeGood();
      Directory('${app.path}/ios/Linked').createSync(recursive: true);
      Link('${app.path}/ios/Linked/Info.plist')
          .createSync('${app.path}/ios/Runner/Info.plist');
      expect(run().$1, 2);
    });

    test('asks which one if there are two release builds', () {
      writeGood();
      final other = _merged.replaceAll('/release/', '/freeRelease/');
      write({other: _fixture('good_manifest.xml')});
      final (code, _, error) = run();
      expect(code, 2);
      expect(error, contains(other));
      expect(run(['--manifest', other]).$1, 0);
      // A debug build is not one for users.
      File('${app.path}/$other').deleteSync();
      write({_merged.replaceAll('/release/', '/debug/'): '<broken'});
      expect(run().$1, 0);
    });

    test('names the library that added a component', () {
      writeBad();
      write({
        'build/app/outputs/logs/manifest-merger-release-report.txt':
            'service#com.example.bad.Service\n'
            'ADDED from [com.example:library:1.0] /home/someone/m.xml:1:5-7\n'
            '\tandroid:exported\n'
            '\t\tADDED from [other:other:1.0] /home/someone/m.xml:1:5-7\n'
            'service#com.example.bad.Asks\n'
            'ADDED from /home/someone/app/AndroidManifest.xml:1:5-7\n',
      });
      // The report has the full name, as the real manifest has it.
      write({
        _merged: _fixture('bad_manifest.xml')
            .replaceAll('android:name=".', 'android:name="com.example.bad.'),
      });
      final added = {
        for (final each in findings())
          each['subject']: (each['evidence']! as Map)['addedBy'],
      };
      expect(added['com.example.bad.Service'], 'com.example:library:1.0');
      expect(added['com.example.bad.Asks'], isNull);
      expect(run().$2, isNot(contains('/home/someone')));
    });

    test('reads the answers of aapt2', () {
      const uri = 'http://schemas.android.com/apk/res/android';
      final root = readXmlTree('''
N: android=$uri (line=2)
  E: manifest (line=2)
    A: package="com.example" (Raw: "com.example")
      E: application (line=5)
        A: $uri:debuggable(0x0101000f)=true
        A: $uri:networkSecurityConfig(0x01010527)=@0x7f100001
          E: service (line=6)
            A: $uri:name(0x01010003)="a.B" (Raw: "a.B")
          E: domain (line=7)
            T: 'example.com'
      E: permission (line=9)
        A: $uri:protectionLevel(0x01010009)=0x2
''')!;
      expect(root['package'], 'com.example');
      final application = root.first('application')!;
      expect(application['android:debuggable'], 'true');
      expect(application.first('service')!['android:name'], 'a.B');
      expect(application.first('domain')!.text, 'example.com');
      expect(root.first('permission')!['android:protectionLevel'], '0x2');
      expect(readXmlTree(''), isNull);

      final resources = ApkResources('''
  type bool id=02 entryCount=1
    resource 0x7f020000 bool/backup
      () true
      (night) false
  type xml id=10 entryCount=1
    resource 0x7f100001 xml/network
      () (file) res/a.xml type=XML
''', (path) => XmlElement(path, 1));
      expect(resources.values('@0x7f020000'), ['true', 'false']);
      expect(resources.xml('@0x7f100001').single.$2, 'res/a.xml');
      expect(resources.xml('@0x7f999999'), isEmpty);
    });
  });

  group('iOS', () {
    test('finds every bad setting', () {
      writeBad();
      const info = 'ios/Runner/Info.plist';
      expect(found(['--platform', 'ios']), {
        'ios.ats.arbitrary_loads $info',
        'ios.ats.domain_http old.example.com',
        'ios.ats.weak_tls old.example.com',
        'ios.url_scheme badapp: (review)',
        'ios.file_sharing $info',
        'ios.documents_in_place $info (review)',
        'ios.usage_description NSCameraUsageDescription (review)',
        'ios.usage_description NSMicrophoneUsageDescription (review)',
        'ios.usage_description.empty NSMicrophoneUsageDescription',
        'ios.extension ios/Share/Info.plist (review)',
        'ios.get_task_allow ios/Runner/Runner.entitlements',
        'ios.associated_domain.developer_mode applinks:example.com',
        'ios.associated_domain.wildcard webcredentials:*.example.com (review)',
        'ios.app_group group.com.example.bad (review)',
        r'ios.keychain_group $(AppIdentifierPrefix)com.example.shared (review)',
      });
    });

    test('iOS ignores the general key next to a narrower one', () {
      writeBad();
      write({
        'ios/Runner/Info.plist': _fixture('bad_info.plist').replaceFirst(
          '<key>NSExceptionDomains</key>',
          '<key>NSAllowsLocalNetworking</key><false/>'
              '<key>NSExceptionDomains</key>',
        ),
      });
      expect(
        found(['--platform', 'ios']),
        isNot(contains('ios.ats.arbitrary_loads ios/Runner/Info.plist')),
      );
    });

    test('entitlements for debug do not fail a build', () {
      writeGood();
      write({'ios/Runner/Debug.entitlements': _fixture('bad.entitlements')});
      expect(
        found(),
        contains('ios.get_task_allow ios/Runner/Debug.entitlements (review)'),
      );
      expect(run().$1, 0);
    });

    test('a broken, binary or missing plist is never a clean result', () {
      for (final text in [
        'bplist00 and more',
        '<plist><dict><key>a</key></dict></plist>',
        '<plist><dict><key>a</key><what/></dict></plist>',
        '<plist><array/></plist>',
        '<plist>',
      ]) {
        writeGood();
        write({'ios/Runner/Info.plist': text});
        expect(run(['--platform', 'ios']).$1, 2, reason: text);
      }
      File('${app.path}/ios/Runner/Info.plist').deleteSync();
      expect(run(['--platform', 'ios']).$1, 2);
    });
  });

  group('source', () {
    Set<String> heuristics(String path, String text) {
      writeGood();
      write({path: text});
      return {
        for (final each in findings())
          if (each['confidence'] == 'heuristic' && each['subject'] == path)
            '${each['id']}:${(each['evidence']! as Map)['line']}',
      };
    }

    test('finds known mistakes in Dart', () {
      expect(
        heuristics('lib/a.dart', r'''
// badCertificateCallback = (a, b, c) => true; http://old.example.net
final a = HttpClient()..badCertificateCallback = (cert, host, port) => true;
final b = 'http://api.shop.io/v1?token=hunter2';
void c() => print('the token is $token');
final d = WebViewController()..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..addJavaScriptChannel('x');
HttpClient e() => HttpClient()..badCertificateCallback = (X509Certificate c, String h, int p) {
  return true;
};
'''),
        {
          'source.tls.accept_all:2',
          'source.tls.accept_all:7',
          'source.http_url:3',
          'source.log.secret:4',
          'source.webview.js_bridge:6',
        },
      );
    });

    test('leaves normal Dart alone', () {
      expect(
        heuristics('lib/a.dart', r'''
final a = HttpClient()..badCertificateCallback = (cert, host, port) => false;
final b = ['http://localhost:8080', 'http://10.0.2.2', 'http://www.w3.org/2000/svg',
  'https://api.shop.io', 'http://example.com/a', 'http://shop.test'];
void c() => print('the token was refreshed');
void d() => debugPrint('$tokenizer');
/* print(password); */
'''),
        isEmpty,
      );
    });

    test('finds known mistakes in Kotlin, and leaves the right code alone', () {
      const folder = 'android/app/src/main/kotlin';
      expect(
        heuristics('$folder/A.kt', '''
val a = PendingIntent.getActivity(this, 0, Intent(this, A::class.java), 0)
val b = PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_MUTABLE)
registerReceiver(receiver, IntentFilter("a"))
openFileOutput("a", MODE_WORLD_READABLE)
web.settings.allowFileAccess = true
override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
    h.proceed()
}
Log.d("a", password)
'''),
        {
          'source.android.pending_intent_flag:1',
          'source.android.mutable_pending_intent:2',
          'source.android.receiver_flag:3',
          'source.android.world_readable:4',
          'source.webview.file_access:5',
          'source.webview.ssl_error:6',
          'source.log.secret:9',
        },
      );
      expect(
        heuristics('$folder/B.kt', '''
val a = PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE)
registerReceiver(receiver, IntentFilter("a"), Context.RECEIVER_NOT_EXPORTED)
registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) = h.cancel()
'''),
        isEmpty,
      );
    });

    test('skips generated code, tests and builds', () {
      writeGood();
      const bad = "final a = 'http://api.shop.io';";
      write({
        'lib/a.g.dart': bad,
        'build/b.dart': bad,
        'test/c.dart': bad,
        'android/app/src/test/kotlin/D.kt': bad,
      });
      expect(json()['summary'], containsPair('heuristic', 0));
    });

    test('finds a build for testers and a package that never starts', () {
      const script = 'flutter build apk --dart-define=SECURITY_MODE=testing';
      expect(heuristics('.github/workflows/a.yml', '# $script\nrun: $script'), {
        'source.build.testing_mode:2',
      });
      write({'lib/main.dart': 'void main() {}'});
      expect(found(), contains('source.package.not_started lib (heuristic)'));
    });

    test('a comment goes, and the lines and texts stay', () {
      expect(
        withoutComments("a // b\n/* c\n*/ 'http://d' \"//\""),
        "a     \n    \n   'http://d' \"//\"",
      );
    });

    test('a heuristic fails a build only if you ask for it', () {
      writeGood();
      write({'lib/a.dart': "final a = 'http://api.shop.io';"});
      expect(run().$1, 0);
      expect(run(['--fail-on', 'info']).$1, 0);
      expect(run(['--fail-on-heuristics']).$1, 1);
      expect(run(['--fail-on-heuristics', '--fail-on', 'high']).$1, 0);
      write({'security_audit.json': '{"failOnHeuristics": true}'});
      expect(run().$1, 1);
    });
  });

  group('config', () {
    void config(Object json) =>
        write({'security_audit.json': jsonEncode(json)});

    test('an accepted finding does not fail, and its reason is shown', () {
      writeGood();
      write({
        _merged: _fixture('good_manifest.xml')
            .replaceFirst('<application', '<application a:testOnly="true"'),
      });
      expect(run().$1, 1);
      config({
        'accepted': [
          {
            'id': 'android.test_only',
            'subject': 'application',
            'reason': 'Only our testers get it',
          },
        ],
      });
      final (code, text, _) = run();
      expect(code, 0);
      expect(text, contains('Only our testers get it'));
      final finding = findings().firstWhere(
        (each) => each['id'] == 'android.test_only',
      );
      expect(finding['status'], 'accepted');
    });

    test('shows what is accepted for nothing, if it was checked', () {
      writeGood();
      config({
        'accepted': [
          {'id': 'ios.file_sharing', 'subject': 'x', 'reason': 'Old'},
        ],
        'expectedExported': ['com.example.good.Main', 'com.example.good.Gone'],
      });
      expect(json()['unusedAcceptances'], [
        'ios.file_sharing for x',
        'expectedExported: com.example.good.Gone',
      ]);
      expect(json(['--platform', 'android'])['unusedAcceptances'], [
        'expectedExported: com.example.good.Gone',
      ]);
      expect(json()['summary'], containsPair('accepted', 1));
    });

    test('compares permissions and hosts with what you expect', () {
      writeBad();
      config({
        'expectedPermissions': {
          'android': ['android.permission.INTERNET'],
          'ios': ['NSCameraUsageDescription'],
        },
        'expectedHosts': ['Example.com'],
      });
      final all = found();
      expect(
        all.where((each) => each.contains('unexpected')),
        unorderedEquals([
          'android.permission.unexpected android.permission.READ_SMS',
          'android.deep_link.unexpected_host com.example.bad.Links *.example.com',
          'ios.permission.unexpected NSMicrophoneUsageDescription',
          'ios.associated_domain.unexpected webcredentials:*.example.com',
        ]),
      );
      expect(all.where((each) => each.contains('sensitive')), isEmpty);
    });

    test('a config with a mistake stops the audit', () {
      writeGood();
      Map<String, Object?> entry(Object? id, Object? subject, Object? reason) =>
          {
            'accepted': [
              {'id': id, 'subject': subject, 'reason': reason},
            ],
          };
      for (final json in [
        [],
        {'acepted': []},
        {'failOn': 'severe'},
        {'failOnHeuristics': 'yes'},
        {'expectedExported': 'a'},
        {
          'expectedPermissions': ['a'],
        },
        {
          'expectedHosts': [1],
        },
        {
          'accepted': ['a'],
        },
        entry('android.unknown', 'a', 'b'),
        entry('android.debuggable', null, 'b'),
        entry('android.debuggable', 'a', null),
        entry('android.debuggable', 'a', ' '),
      ]) {
        config(json);
        expect(run().$1, 2, reason: '$json');
      }
      write({'security_audit.json': '{'});
      expect(run().$1, 2);
      expect(run(['--config', 'missing.json']).$1, 2);
    });
  });

  group('command', () {
    test('wrong options stop the audit', () {
      writeGood();
      for (final options in [
        ['--typo'],
        ['extra'],
        ['--platform'],
        ['--platform', 'web'],
        ['--fail-on', 'severe'],
        ['--config', '--json'],
        ['--platform', 'ios', '--platform', 'ios'],
        ['--manifest', 'a', '--apk', 'b'],
        ['--platform', 'ios', '--apk', 'b'],
        ['--output', 'missing/folder/a.json'],
      ]) {
        final (code, out, err) = run(options);
        expect(code, 2, reason: '$options');
        expect(out, isEmpty, reason: '$options');
        expect(err, isNotEmpty, reason: '$options');
      }
      expect(run(['--help']).$1, 0);
      File('${app.path}/pubspec.yaml').deleteSync();
      expect(run().$1, 2);
    });

    test('--fail-on decides which confirmed findings fail', () {
      writeGood();
      write({
        _merged: _fixture('good_manifest.xml')
            .replaceFirst('<application', '<application a:testOnly="true"'),
      });
      expect(run(['--fail-on', 'medium']).$1, 1);
      expect(run(['--fail-on=high']).$1, 0);
      // The launcher is info and review.
      writeGood();
      expect(run(['--fail-on', 'info']).$1, 0);
    });

    test('the JSON has the same shape for every finding', () {
      writeBad();
      write({'lib/a.dart': "final a = 'http://api.shop.io';"});
      final result = json();
      expect(result['formatVersion'], 1);
      expect(
        result.keys,
        containsAll(['complete', 'exitCode', 'inputs', 'problems', 'summary']),
      );
      for (final each in findings()) {
        expect(
          each.keys,
          containsAll([
            'id', 'title', 'platform', 'category', 'severity', 'confidence', //
            'status', 'subject', 'evidence', 'remediation', 'reference',
          ]),
        );
        expect(auditRules, contains(each['id']));
        expect(each['platform'], isIn(['android', 'ios', 'source']));
      }
    });

    test('no secret, value or folder of the computer is in a report', () {
      writeBad();
      write({
        'lib/a.dart': '''
final a = 'http://user:hunter2@api.shop.io/hunter2?token=hunter2#hunter2';
void b() { print('hunter2 \$password'); }
''',
        _merged: _fixture('bad_manifest.xml').replaceFirst(
          '</application>',
          '<meta-data android:name="key" android:value="hunter2"/></application>',
        ),
      });
      for (final options in [
        ['--json'],
        <String>[],
      ]) {
        final text = run(options).$2;
        expect(text, contains('api.shop.io'));
        expect(text, isNot(contains('hunter2')));
        expect(text, isNot(contains(app.path)));
      }
    });

    test('--output writes the file, and only the summary to the screen', () {
      writeGood();
      final (code, text, _) = run(['--json', '--output', 'report.json']);
      expect(code, 0);
      expect(text.trim().split('\n'), hasLength(1));
      final file = File('${app.path}/report.json').readAsStringSync();
      expect((jsonDecode(file) as Map)['exitCode'], 0);
    });

    test('runs with dart alone, and without Flutter', () {
      final flutter = Platform.environment['FLUTTER_ROOT'];
      if (flutter == null) return markTestSkipped('There is no FLUTTER_ROOT');
      final dart = '$flutter/bin/cache/dart-sdk/bin/dart';
      int code() => Process.runSync(dart, [
        'run',
        '${Directory.current.path}/bin/audit.dart',
      ], workingDirectory: app.path).exitCode;
      expect(code(), 2);
      writeGood();
      expect(code(), 0);
      writeBad();
      expect(code(), 1);
    });

    test('the documentation has every id', () {
      final text = File('doc/application_security_audit.md').readAsStringSync();
      for (final id in auditRules.keys) {
        expect(text, contains('`$id`'), reason: id);
      }
    });
  });
}
