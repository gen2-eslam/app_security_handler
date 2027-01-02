import 'dart:math';

import 'package:app_security_handler/src/deep_link_policy.dart';
import 'package:app_security_handler/src/request_decision.dart';
import 'package:app_security_handler/src/url_rules.dart';
import 'package:flutter_test/flutter_test.dart';

const _malformed = {RejectionReason.malformed};
const _path = {RejectionReason.path};
const _host = {RejectionReason.host};
const _port = {RejectionReason.port};
const _invalid = {RejectionReason.invalidParameter};
const _none = <RejectionReason>{};

void main() {
  final policy = DeepLinkPolicy(
    schemes: {'https'},
    hosts: {'example.com'},
    paths: {'/', '/account', '/orders/:id', '/orders/:id/items/:item'},
    parameters: {
      'page': ValueRule.integer(min: 1, max: 50),
      'tab': ValueRule.oneOf({'open', 'done'}),
      'code': ValueRule.text(pattern: RegExp('[A-Z]{3}|[A-Z]{5}')),
      'note': ValueRule.text(maxLength: 10),
      'next': ValueRule.link(hosts: {'pay.example.com'}),
      'bad': ValueRule.custom((_) => throw StateError('bug')),
    },
  );

  void checkTexts(
    DeepLinkPolicy policy,
    Map<String, Set<RejectionReason>> cases,
  ) {
    for (final MapEntry(key: link, value: reasons) in cases.entries) {
      test(Uri.encodeFull(link), () {
        final decision = policy.checkText(link);
        expect(decision.kind, RequestKind.deepLink);
        expect(decision.reasons, reasons);
      });
    }
  }

  group('address:', () {
    checkTexts(policy, {
      'https://example.com/account': _none,
      'https://example.com': _none,
      'https://example.com/': _none,
      'https://EXAMPLE.com/account': _none,
      'https://example.com:443/account': _none,
      'HTTPS://example.com/account': {RejectionReason.scheme},
      'http://example.com/account': {RejectionReason.scheme},
      'javascript:alert(1)': {
        RejectionReason.scheme,
        RejectionReason.host,
        RejectionReason.path,
      },
      // Names that only look like ours.
      'https://evilexample.com/account': _host,
      'https://example.com.evil.com/account': _host,
      'https://www.example.com/account': _host,
      'https://example.com./account': _host,
      'https://xn--xample-2of.com/account': _host,
      'https://ex%61mple.com/account': _host,
      'https://example.com%2eevil.com/account': _host,
      'https://[::1]/account': _host,
      'https://[::1]:443/account': _host,
      'https://[::ffff:1.2.3.4/account': {
        RejectionReason.host,
        RejectionReason.port,
      },
      'https:///account': _host,
      'https:/account': _host,
      'https:account': {RejectionReason.host, RejectionReason.path},
      // Cyrillic, a soft hyphen and an ideographic full stop.
      'https://\u0435xample.com/account': {
        RejectionReason.malformed,
        RejectionReason.host,
      },
      'https://exam\u00adple.com/account': {
        RejectionReason.malformed,
        RejectionReason.host,
      },
      'https://example\u3002com/account': {
        RejectionReason.malformed,
        RejectionReason.host,
      },
      'https://example.com@evil.com/account': {
        RejectionReason.userInfo,
        RejectionReason.host,
      },
      'https://user:secret@example.com/account': {RejectionReason.userInfo},
      'https://@example.com/account': {RejectionReason.userInfo},
      'https://a@b@example.com/account': {RejectionReason.userInfo},
      'https://example.com:8443/account': _port,
      'https://example.com:/account': _port,
      'https://example.com:0443/account': _port,
      'https://example.com:+443/account': _port,
      'https://example.com:443:443/account': _port,
      'https://example.com:99999999999999999999/account': _port,
      // No scheme, or not readable.
      '': _malformed,
      '/account': _malformed,
      '//example.com/account': _malformed,
      '://example.com': _malformed,
      ' https://example.com/account': _malformed,
      'https://example.com/account ': _malformed,
      'https://example.com/acc\nount': _malformed,
      'https://example.com/acc\tount': _malformed,
      'https://example.com/\u0000': _malformed,
      r'https:\\example.com/account': _malformed,
      r'https://example.com\account': _malformed,
      r'https://example.com\@evil.com/account': _malformed,
    });
  });

  group('path:', () {
    checkTexts(policy, {
      'https://example.com/orders/7': _none,
      'https://example.com/orders/a-b_c.d~': _none,
      'https://example.com/orders/%D9%85%D8%B1': _none,
      'https://example.com/orders/7/items/8': _none,
      'https://example.com/orders/..a': _none,
      'https://example.com/accounts': _path,
      'https://example.com/account/': _path,
      'https://example.com/account/delete': _path,
      'https://example.com/Account': _path,
      'https://example.com/orders': _path,
      'https://example.com/orders/': _path,
      'https://example.com/orders/7/edit': _path,
      'https://example.com/orders/7;a=b': _path,
      'https://example.com/orders/a@b': _path,
      'https://example.com//account': _malformed,
      'https://example.com/orders//7': _malformed,
      'https://example.com/a/../account': _malformed,
      'https://example.com/./account': _malformed,
      'https://example.com/orders/..': _malformed,
      'https://example.com/orders/%2e%2e': _malformed,
      'https://example.com/orders/.%2E': _malformed,
      'https://example.com/orders/a%2Fb': _malformed,
      'https://example.com/orders/a%5Cb': _malformed,
      'https://example.com/orders/%00': _malformed,
      'https://example.com/orders/%0A': _malformed,
      'https://example.com/orders/a%20b': _malformed,
      'https://example.com/orders/a%252Fb': _malformed,
      'https://example.com/%61ccount': _malformed,
      'https://example.com/orders/%': _malformed,
      'https://example.com/orders/%zz': _malformed,
      'https://example.com/orders/%4': _malformed,
      'https://example.com/orders/%FF': _malformed,
      // Too long a form of a slash, half of a pair, and a C1 control character.
      'https://example.com/orders/%C0%AF': _malformed,
      'https://example.com/orders/%ED%A0%80': _malformed,
      'https://example.com/orders/%C2%85': _malformed,
      'https://example.com/orders/\u00e9': _malformed,
    });
  });

  group('parameters:', () {
    const link = 'https://example.com/account';
    checkTexts(policy, {
      '$link?': _none,
      '$link?page=1': _none,
      '$link?page=50&tab=done': _none,
      '$link?%70age=1': _none,
      '$link?page=0': _invalid,
      '$link?page=51': _invalid,
      '$link?page=-1': _invalid,
      '$link?page=01': _invalid,
      '$link?page=+1': _invalid,
      '$link?page=1e1': _invalid,
      '$link?page=0x1': _invalid,
      '$link?page=99999999999999999999': _invalid,
      '$link?page=': _invalid,
      '$link?page': _invalid,
      '$link?page=%D9%A1': _invalid,
      '$link?tab=Open': _invalid,
      '$link?code=ABC': _none,
      '$link?code=ABCDE': _none,
      '$link?code=ABCD': _invalid,
      '$link?code=xABC': _invalid,
      '$link?note=a+b%20c': _none,
      '$link?note=a%2Bb%26c': _none,
      '$link?note=100%25': _none,
      '$link?note=12345678901': _invalid,
      '$link?bad=1': _invalid,
      '$link?other=1': {RejectionReason.unknownParameter},
      '$link?Page=1': {RejectionReason.unknownParameter},
      '$link?page=1&page=1': {RejectionReason.duplicateParameter},
      '$link?page=1&p%61ge=2': {RejectionReason.duplicateParameter},
      '$link?page=1;tab=open': _invalid,
      '$link?=1': _malformed,
      '$link?&page=1': _malformed,
      '$link?page=1&': _malformed,
      '$link?note=%00': _malformed,
      '$link?note=%0d%0a': _malformed,
      '$link?note=%': _malformed,
      '$link?note=%zz': _malformed,
      '$link?note=%ff': _malformed,
      '$link?note=%2541': _malformed,
      '$link?note={a}': _malformed,
      '$link#': {RejectionReason.fragment},
      '$link#page=1': {RejectionReason.fragment},
      '$link#%ff': {RejectionReason.fragment, RejectionReason.malformed},
    });

    for (final (next, isAllowed) in [
      ('https://pay.example.com/a?b=c%20d', true),
      ('https://pay.example.com', true),
      ('https://evil.com/', false),
      ('https://pay.example.com.evil.com/', false),
      ('https://pay.example.com@evil.com/', false),
      (r'https://evil.com\@pay.example.com/', false),
      ('http://pay.example.com/', false),
      ('//evil.com', false),
      ('/account', false),
      ('javascript:alert(1)//pay.example.com', false),
      ('https:evil.com', false),
      (' https://pay.example.com/', false),
      ('https://pay.example.com/%zz', false),
    ]) {
      test('next=$next', () {
        final text = '$link?next=${Uri.encodeQueryComponent(next)}';
        expect(policy.checkText(text).isAllowed, isAllowed);
        expect(policy.check(Uri.parse(text)).isAllowed, isAllowed);
      });
    }

    test('a required one must be there', () {
      final policy = DeepLinkPolicy(
        schemes: {'https'},
        hosts: {'example.com'},
        paths: {'/account'},
        parameters: {'id': ValueRule.integer(required: true)},
      );
      expect(policy.checkText('$link?id=1').isAllowed, isTrue);
      expect(policy.checkText(link).reasons, {
        RejectionReason.missingParameter,
      });
    });

    test(
      'unknown ones and a fragment can be accepted, but not broken ones',
      () {
        final policy = DeepLinkPolicy(
          schemes: {'https'},
          hosts: {'example.com'},
          paths: {'/account'},
          allowUnknownParameters: true,
          allowFragment: true,
        );
        expect(policy.checkText('$link?utm_source=a#top').isAllowed, isTrue);
        expect(policy.checkText('$link?a=1&a=2').reasons, {
          RejectionReason.duplicateParameter,
        });
        expect(policy.checkText('$link?a=%ff').reasons, _malformed);
        expect(policy.checkText('$link#%ff').reasons, _malformed);
      },
    );

    test('a pattern keeps its flags and must match everything', () {
      final rule = ValueRule.text(
        pattern: RegExp('^ab\$|c', caseSensitive: false, multiLine: true),
      );
      expect(rule.acceptsText('AB'), isTrue);
      expect(rule.acceptsText('C'), isTrue);
      expect(rule.acceptsText('ab\nx'), isFalse);
      expect(rule.acceptsText('cx'), isFalse);
    });
  });

  test('collects every broken rule', () {
    const link = 'http://u@evil.com:81/x?y=1&page=0&page=1#z';
    expect(policy.checkText(link).reasons, {
      RejectionReason.scheme,
      RejectionReason.userInfo,
      RejectionReason.host,
      RejectionReason.port,
      RejectionReason.path,
      RejectionReason.unknownParameter,
      RejectionReason.invalidParameter,
      RejectionReason.duplicateParameter,
      RejectionReason.fragment,
    });
  });

  test('rejects a link that is too long', () {
    final policy = DeepLinkPolicy(
      schemes: {'https'},
      hosts: {'example.com'},
      paths: {'/orders/:id'},
      maxLength: 30,
    );
    const start = 'https://example.com/orders/';
    expect(policy.checkText('${start}123').isAllowed, isTrue);
    expect(policy.checkText('${start}1234').reasons, {RejectionReason.tooLong});
  });

  group('custom scheme without a host:', () {
    checkTexts(DeepLinkPolicy(schemes: {'myapp'}, paths: {'/orders/:id'}), {
      'myapp:///orders/7': _none,
      'myapp:/orders/7': _none,
      'myapp://orders/7': {RejectionReason.host, RejectionReason.path},
      'myapp:orders/7': _path,
      'myapp:': _path,
      'myapp://': _path,
      'myapp://:80/orders/7': _port,
      'myapp2:/orders/7': {RejectionReason.scheme},
    });
  });

  group('custom scheme with a host:', () {
    final policy = DeepLinkPolicy(
      schemes: {'myapp'},
      hosts: {'orders'},
      paths: {'/', '/:id'},
    );
    checkTexts(policy, {
      'myapp://orders/7': _none,
      'myapp://orders': _none,
      'myapp:///7': _host,
      'myapp:/7': _host,
      'myapp:7': {RejectionReason.host, RejectionReason.path},
      'myapp://other/7': _host,
      'myapp://orders:80/7': _port,
    });
  });

  group('subdomains and ports:', () {
    final policy = DeepLinkPolicy(
      schemes: {'https'},
      hosts: {'example.com'},
      paths: {'/'},
      includeSubdomains: true,
      ports: {8443},
    );
    checkTexts(policy, {
      'https://example.com:8443/': _none,
      'https://a.example.com/': _none,
      'https://a.b.example.com:8443/': _none,
      'https://evilexample.com/': _host,
      'https://.example.com/': _host,
      'https://a..example.com/': _host,
      'https://-.example.com/': _host,
      'https://evil.com%2f.example.com/': _host,
      'https://a.example.com./': _host,
      'https://a.example.com.evil.com/': _host,
      'https://[::1].example.com/': _host,
      'https://a.example.com:80/': _port,
    });
  });

  group('rules with a mistake are refused:', () {
    DeepLinkPolicy create({
      Set<String> schemes = const {'https'},
      Set<String> hosts = const {'example.com'},
      Set<String> paths = const {'/'},
      bool includeSubdomains = false,
      Set<int> ports = const {},
      int maxLength = 100,
    }) => DeepLinkPolicy(
      schemes: schemes,
      hosts: hosts,
      paths: paths,
      includeSubdomains: includeSubdomains,
      ports: ports,
      maxLength: maxLength,
    );

    final mistakes = <String, Object Function()>{
      'no scheme': () => create(schemes: {}),
      'no path': () => create(paths: {}),
      'https without a host': () => create(hosts: {}),
      'maxLength': () => create(maxLength: 0),
      'integer range': () => ValueRule.integer(min: 2, max: 1),
      'oneOf nothing': () => ValueRule.oneOf({}),
      'text length': () => ValueRule.text(maxLength: 0),
      'link without a host': () => ValueRule.link(hosts: {}),
      'link with a star': () => ValueRule.link(hosts: {'*'}),
      for (final scheme in [
        'HTTPS',
        'https://',
        'https:',
        '',
        '*',
        'javascript',
        'file',
        'content',
        'data',
        'intent',
      ])
        'scheme "$scheme"': () => create(schemes: {scheme}),
      for (final host in [
        '',
        '*',
        '*.example.com',
        'Example.com',
        'example.com.',
        '.example.com',
        'example.com:443',
        'https://example.com',
        'example.com/a',
        'a@example.com',
        '[::1]',
        '\u0435xample.com',
      ])
        'host "$host"': () => create(hosts: {host}),
      for (final host in ['com', 'localhost', '10.0.2.2'])
        'subdomains of "$host"': () =>
            create(hosts: {host}, includeSubdomains: true),
      for (final path in [
        '',
        'account',
        '/a*',
        '/*',
        '/a//b',
        '//',
        '/../a',
        '/a/.',
        '/a?b',
        '/a#b',
        '/:',
        '/a:id',
        '/:id.html',
        '/%61',
        '/a b',
      ])
        'path "$path"': () => create(paths: {path}),
      for (final port in [0, -1, 65536])
        'port $port': () => create(ports: {port}),
    };
    for (final MapEntry(key: name, value: make) in mistakes.entries) {
      test(name, () => expect(make, throwsArgumentError));
    }

    test('but a final slash is a path of its own', () {
      final policy = create(paths: {'/a/'});
      expect(policy.checkText('https://example.com/a/').isAllowed, isTrue);
      expect(policy.checkText('https://example.com/a').reasons, _path);
    });
  });

  test('later changes to the sets of the app do not count', () {
    final hosts = {'example.com'};
    final policy = DeepLinkPolicy(
      schemes: {'https'},
      hosts: hosts,
      paths: {'/'},
    );
    hosts.add('evil.com');
    expect(policy.checkText('https://evil.com/').reasons, _host);
    expect(() => policy.hosts.add('evil.com'), throwsUnsupportedError);
  });

  group('Uri.parse hides what checkText finds:', () {
    for (final link in [
      'HTTPS://example.com/account',
      'https://@example.com/account',
      'https://example.com:/account',
      'https://example.com:0443/account',
      'https://ex%61mple.com/account',
      'https://example.com/a/../account',
      'https://example.com/a/%2e%2e/account',
      'https://example.com/%61ccount',
      r'https://example.com\account',
      r'https:\\example.com/account',
    ]) {
      test(link, () {
        final uri = Uri.parse(link);
        expect(policy.checkText(link).isAllowed, isFalse);
        // What is left is safe: it is the address that the app will use.
        expect(policy.check(uri).isAllowed, isTrue);
        expect(uri.toString(), startsWith('https://example.com'));
        expect(uri.path, '/account');
      });
    }

    test('a wrong % code in a parameter', () {
      const link = 'https://example.com/account?note=%zz';
      expect(policy.checkText(link).reasons, _malformed);
      expect(policy.check(Uri.parse(link)).isAllowed, isTrue);
    });

    test('but not what is still in the Uri', () {
      for (final link in [
        'https://:@example.com/account',
        'https://example.com//account',
        'https://example.com/orders/a%2Fb',
        'https://example.com/orders/a%252Fb',
        'https://example.com/orders/%zz',
        'https://example.com/orders/%FF',
        'https://example.com/account?note=%FF',
        r'https://example.com\@evil.com/account',
        'https://example.com%2eevil.com/account',
      ]) {
        expect(policy.check(Uri.parse(link)).isAllowed, isFalse, reason: link);
      }
    });
  });

  test('a Uri that throws is rejected', () {
    expect(policy.check(_BrokenUri()).reasons, _malformed);
  });

  test('a decision shows nothing of the link', () {
    final text = policy.checkText('https://secret.com/token?key=1').toString();
    expect(text, isNot(contains('secret')));
    expect(text, isNot(contains('token')));
    expect(text, isNot(contains('key')));
  });

  test('random links: never throws, and allows only what is listed', () {
    final random = Random(20270102);
    const pieces = [
      'https', 'http', 'myapp', ':', '/', '//', '///', r'\', '@', '.', '..', //
      'example.com',
      'EXAMPLE.com',
      'evil.com',
      'a.example.com',
      'xn--',
      '[',
      ']',
      '::1',
      '443',
      '8443',
      'account',
      'orders',
      '7',
      '?',
      '#',
      '&',
      '=',
      'page',
      'next', '%', '%2e', '%2F', '%00', '%25', '%ff', '%D9%85', '+', ' ', '\t',
      '\n', '\u0000', '\u00e9', '\u202e', '\ud800', '\u{1f600}', ';', '*', '-',
    ];
    final withSubdomains = DeepLinkPolicy(
      schemes: {'https', 'myapp'},
      hosts: {'example.com'},
      paths: {'/', '/account', '/orders/:id'},
      includeSubdomains: true,
      allowUnknownParameters: true,
      allowFragment: true,
    );
    var allowed = 0;
    for (var i = 0; i < 60000; i++) {
      // Most start almost right, or nothing would get far.
      final text = [
        if (i % 4 != 0) 'https://',
        if (i % 4 > 1) 'example.com',
        for (var n = random.nextInt(8); n > 0; n--)
          pieces[random.nextInt(pieces.length)],
      ].join();
      final uri = Uri.tryParse(text);
      for (final (policy, hasSubdomains) in [
        (policy, false),
        (withSubdomains, true),
      ]) {
        final ofText = policy.checkText(text);
        final ofUri = uri == null ? null : policy.check(uri);
        if (ofText.isAllowed) {
          // Dart must read it in the same way, and a stricter check is not undone.
          expect(uri, isNotNull, reason: text);
          expect(ofUri!.isAllowed, isTrue, reason: text);
        }
        if (ofUri != null && ofUri.isAllowed) {
          allowed++;
          final host = uri!.host;
          expect(
            host == 'example.com' ||
                hasSubdomains && host.endsWith('.example.com'),
            isTrue,
            reason: text,
          );
          expect(uri.userInfo, isEmpty, reason: text);
          expect(uri.hasPort, isFalse, reason: text);
          expect(uri.pathSegments, isNot(contains('..')), reason: text);
          expect(() => uri.queryParametersAll, returnsNormally);
        }
      }
    }
    expect(allowed, greaterThan(500));
  });
}

class _BrokenUri implements Uri {
  @override
  String toString() => throw StateError('broken');

  @override
  dynamic noSuchMethod(Invocation invocation) => throw StateError('broken');
}
