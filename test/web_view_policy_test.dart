import 'dart:convert';
import 'dart:math';

import 'package:app_security_handler/src/request_decision.dart';
import 'package:app_security_handler/src/url_rules.dart';
import 'package:app_security_handler/src/web_view_policy.dart';
import 'package:flutter_test/flutter_test.dart';

const _malformed = {RejectionReason.malformed};
const _scheme = {RejectionReason.scheme};
const _schemeAndHost = {RejectionReason.scheme, RejectionReason.host};
const _host = {RejectionReason.host};
const _port = {RejectionReason.port};
const _message = {RejectionReason.message};
const _invalid = {RejectionReason.invalidParameter};
const _none = <RejectionReason>{};

void main() {
  final policy = WebViewPolicy(
    hosts: {'shop.example.com'},
    messages: {
      'close': {},
      'open': {
        'id': ValueRule.integer(required: true),
        'tab': ValueRule.oneOf({'info', 'price'}),
        'big': ValueRule.boolean(),
        'note': ValueRule.text(maxLength: 5),
        'bad': ValueRule.custom((_) => throw StateError('bug')),
      },
    },
  );

  group('navigation:', () {
    final cases = <String, Set<RejectionReason>>{
      'https://shop.example.com': _none,
      'https://shop.example.com/a/b?c=d|e&f=100%#g': _none,
      'https://shop.example.com:443/': _none,
      'https://shop.example.com/?next=https://evil.com/': _none,
      r'https://shop.example.com/?a=\b': _none,
      'http://shop.example.com/': _scheme,
      'https://example.com/': _host,
      'https://a.shop.example.com/': _host,
      'https://evilshop.example.com/': _host,
      'https://shop.example.com.evil.com/': _host,
      'https://shop.example.com./': _host,
      'https://evil.com/?https://shop.example.com/': _host,
      'https://evil.com#@shop.example.com/': _host,
      'https:///a': _host,
      'https://[::1]/': _host,
      'https://shop.example.com:8443/': _port,
      'https://shop.example.com@evil.com/': {
        RejectionReason.userInfo,
        RejectionReason.host,
      },
      'https://u:p@shop.example.com/': {RejectionReason.userInfo},
      'javascript:alert(1)': _schemeAndHost,
      'javascript://shop.example.com/%0aalert(1)': _scheme,
      'data:text/html,a': _schemeAndHost,
      'file:///etc/hosts': _schemeAndHost,
      'content://shop.example.com/a': _scheme,
      'blob:https://shop.example.com/a': _schemeAndHost,
      'about:blank': _schemeAndHost,
      'about:srcdoc': _schemeAndHost,
      'intent://shop.example.com/#Intent;scheme=https;end': _scheme,
      'market://details?id=a': _schemeAndHost,
      '': _malformed,
      'shop.example.com': _malformed,
      '//shop.example.com/': _malformed,
      r'https://evil.com\@shop.example.com/': _malformed,
      r'https:\\shop.example.com/': _malformed,
      'java\nscript:alert(1)': _malformed,
      ' https://shop.example.com/': _malformed,
      'https://shop.example.com\t/': _malformed,
    };
    for (final MapEntry(key: url, value: reasons) in cases.entries) {
      test(Uri.encodeFull(url), () {
        final decision = policy.checkNavigationText(url);
        expect(decision.kind, RequestKind.webNavigation);
        expect(decision.reasons, reasons);
      });
    }

    test('a Uri is checked in the same way', () {
      expect(
        policy
            .checkNavigation(Uri.parse('https://shop.example.com/a'))
            .isAllowed,
        isTrue,
      );
      expect(
        policy.checkNavigation(Uri.parse('https://evil.com/')).reasons,
        _host,
      );
      expect(policy.checkNavigation(Uri()).reasons, _malformed);
      expect(policy.checkNavigation(_BrokenUri()).reasons, _malformed);
    });

    test('the text finds what Uri.parse has repaired', () {
      const url = r'https:\\shop.example.com/';
      expect(policy.checkNavigation(Uri.parse(url)).isAllowed, isTrue);
      expect(policy.checkNavigationText(url).reasons, _malformed);
    });

    test('options add only what they say', () {
      final policy = WebViewPolicy(
        hosts: {'10.0.2.2'},
        allowHttp: true,
        allowAboutBlank: true,
        ports: {8080},
      );
      expect(policy.checkNavigationText('http://10.0.2.2/').isAllowed, isTrue);
      expect(
        policy.checkNavigationText('http://10.0.2.2:8080/').isAllowed,
        isTrue,
      );
      expect(policy.checkNavigationText('about:blank').isAllowed, isTrue);
      expect(policy.checkNavigationText('about:blank#a').isAllowed, isFalse);
      expect(policy.checkNavigationText('about:config').isAllowed, isFalse);
      expect(policy.checkNavigationText('http://10.0.2.2:443/').reasons, _port);
      expect(policy.checkNavigationText('http://167772674/').reasons, _host);
    });
  });

  group('message:', () {
    final origin = Uri.parse('https://shop.example.com');

    Set<RejectionReason> check(String message) =>
        policy.checkMessage(message, origin: origin, isMainFrame: true).reasons;

    final cases = <String, Set<RejectionReason>>{
      '{"type":"close"}': _none,
      '{"type":"open","id":7}': _none,
      '{"type":"open","id":7,"tab":"info","big":true,"note":"a"}': _none,
      '{"type":"open"}': {RejectionReason.missingParameter},
      '{"type":"open","id":null}': _invalid,
      '{"type":"open","id":"7"}': _invalid,
      '{"type":"open","id":7.0}': _invalid,
      '{"type":"open","id":-1}': _invalid,
      '{"type":"open","id":[7]}': _invalid,
      '{"type":"open","id":7,"big":"true"}': _invalid,
      '{"type":"open","id":7,"big":1}': _invalid,
      '{"type":"open","id":7,"tab":"other"}': _invalid,
      '{"type":"open","id":7,"note":"123456"}': _invalid,
      '{"type":"open","id":7,"note":{"a":1}}': _invalid,
      '{"type":"open","id":7,"bad":"a"}': _invalid,
      '{"type":"open","id":7,"admin":true}': {RejectionReason.unknownParameter},
      '{"type":"close","id":7}': {RejectionReason.unknownParameter},
      '{"type":"open","a":1}': {
        RejectionReason.unknownParameter,
        RejectionReason.missingParameter,
      },
      '{"type":"pay"}': _message,
      '{"type":"Close"}': _message,
      '{"type":null}': _message,
      '{"type":["close"]}': _message,
      '{}': _message,
      '[]': _message,
      '"close"': _message,
      'null': _message,
      '': _message,
      'close': _message,
      '{"type":"close"': _message,
      '{"type":"close"} x': _message,
    };
    for (final MapEntry(key: message, value: reasons) in cases.entries) {
      test(message, () => expect(check(message), reasons));
    }

    test('the size and the depth cannot cause harm', () {
      final policy = WebViewPolicy(
        hosts: {'shop.example.com'},
        messages: {'close': {}},
        maxMessageLength: 2000000,
      );
      RequestDecision check(String message) =>
          policy.checkMessage(message, origin: origin, isMainFrame: true);
      expect(check('[' * 1000000).reasons, _message);
      expect(check(' ' * 2000001).reasons, {RejectionReason.tooLong});
    });

    test('the origin must be one of the hosts', () {
      for (final (origin, isAllowed) in [
        ('https://shop.example.com', true),
        ('https://shop.example.com/', true),
        ('https://shop.example.com:443', true),
        ('http://shop.example.com', false),
        ('https://evil.com', false),
        ('https://shop.example.com:8443', false),
        ('https://u@shop.example.com', false),
        // Not an origin, so the app has passed something else.
        ('https://shop.example.com/page', false),
        ('https://shop.example.com?a', false),
        ('https://shop.example.com#a', false),
        ('null', false),
        ('', false),
        ('file://', false),
      ]) {
        final decision = policy.checkMessage(
          '{"type":"close"}',
          origin: Uri.parse(origin),
          isMainFrame: true,
        );
        expect(decision.kind, RequestKind.webMessage);
        expect(
          decision.reasons,
          isAllowed ? _none : {RejectionReason.origin},
          reason: origin,
        );
      }
    });

    test('an unknown origin is rejected, whatever else is allowed', () {
      final policy = WebViewPolicy(
        hosts: {'shop.example.com'},
        messages: {'close': {}},
        allowHttp: true,
        allowAboutBlank: true,
        allowSubframes: true,
      );
      for (final origin in [null, Uri.parse('about:blank'), _BrokenUri()]) {
        for (final isMainFrame in [null, true, false]) {
          final decision = policy.checkMessage(
            '{"type":"close"}',
            origin: origin,
            isMainFrame: isMainFrame,
          );
          expect(decision.reasons, {RejectionReason.origin});
        }
      }
    });

    test('another frame is rejected, also if it is not known', () {
      final withFrames = WebViewPolicy(
        hosts: {'shop.example.com'},
        messages: {'close': {}},
        allowSubframes: true,
      );
      for (final isMainFrame in [false, null]) {
        RequestDecision check(WebViewPolicy policy) => policy.checkMessage(
          '{"type":"close"}',
          origin: origin,
          isMainFrame: isMainFrame,
        );
        expect(check(policy).reasons, {RejectionReason.origin});
        expect(check(withFrames).isAllowed, isTrue);
      }
    });

    test('collects the reasons of the origin and of the message', () {
      final decision = policy.checkMessage(
        '{"type":"open","id":"secret","x":1}',
        origin: Uri.parse('https://evil.com'),
        isMainFrame: true,
      );
      expect(decision.reasons, {
        RejectionReason.origin,
        RejectionReason.invalidParameter,
        RejectionReason.unknownParameter,
      });
      expect(decision.toString(), isNot(contains('secret')));
      expect(decision.toString(), isNot(contains('evil')));
    });
  });

  group('rules with a mistake are refused:', () {
    for (final (name, make) in <(String, Object Function())>[
      ('no host', () => WebViewPolicy(hosts: {})),
      ('a star', () => WebViewPolicy(hosts: {'*.example.com'})),
      ('a scheme', () => WebViewPolicy(hosts: {'https://example.com'})),
      ('a port', () => WebViewPolicy(hosts: {'example.com'}, ports: {0})),
      (
        'a field named type',
        () => WebViewPolicy(
          hosts: {'example.com'},
          messages: {
            'a': {'type': ValueRule.integer()},
          },
        ),
      ),
      (
        'no length',
        () => WebViewPolicy(hosts: {'example.com'}, maxMessageLength: 0),
      ),
    ]) {
      test(name, () => expect(make, throwsArgumentError));
    }
  });

  test('random input: never throws, and allows only the host', () {
    final random = Random(20270102);
    const pieces = [
      'https',
      'http',
      'javascript',
      'about:blank',
      ':',
      '/',
      '//',
      r'\',
      '@', //
      '.',
      'shop.example.com',
      'evil.com',
      '[',
      ']',
      '443',
      '?',
      '#',
      '%',
      '%2e',
      '%00', ' ', '\n', '\u0000', '\u00e9', '\ud800', '{', '}', '"', 'type',
      '"type":"close"', ',', '1', 'null',
    ];
    var allowed = 0;
    for (var i = 0; i < 60000; i++) {
      final text = [
        if (i.isEven) 'https://',
        if (i % 4 == 0) 'shop.example.com',
        for (var n = random.nextInt(7); n > 0; n--)
          pieces[random.nextInt(pieces.length)],
      ].join();
      final uri = Uri.tryParse(text);
      final ofText = policy.checkNavigationText(text);
      if (ofText.isAllowed) {
        allowed++;
        expect(uri?.host, 'shop.example.com', reason: text);
        expect(uri?.scheme, 'https', reason: text);
      }
      if (uri != null && policy.checkNavigation(uri).isAllowed) {
        expect(uri.host, 'shop.example.com', reason: text);
      }
      final message = policy.checkMessage(text, origin: uri, isMainFrame: true);
      if (message.isAllowed) {
        expect(uri?.host, 'shop.example.com', reason: text);
      }
      final json = policy.checkMessage(
        text,
        origin: Uri.parse('https://shop.example.com'),
        isMainFrame: true,
      );
      if (json.isAllowed) expect(jsonDecode(text), {'type': 'close'});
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
