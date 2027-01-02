import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/certificate_pinning.dart';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:flutter_test/flutter_test.dart';

// Self-signed certificates for localhost, used only here. The pins come from
// the openssl command in the README.
const _rsaPin = 'bG8uJXckd51NecQuupjpIbWHvWUPCBFSuB7x6qNi7LA=';
const _ecPin = 'ORXQOc65ZHpuOmeZ26iaPUYGV5fC2m2wJdnG9gWFHcI=';

// The first version of X.509, which has no field for its version.
const _v1Pin = 'SLj4pkuI+3LK2BNWVWYnp96KwV1EPZ+HW/8rWHJ6vek=';

String _fixture(String name) => 'test/fixtures/$name.pem';

Uint8List _derFromPem(String pem) => base64.decode(
  pem.split('\n').where((line) => !line.startsWith('-----')).join(),
);

void main() {
  // Trusts both certificates, like a device with an added proxy certificate.
  final trusted = SecurityContext()
    ..setTrustedCertificates(_fixture('rsa_cert'))
    ..setTrustedCertificates(_fixture('ec_cert'));

  late HttpServer server;
  late int requests;

  setUp(() async {
    requests = 0;
    server = await HttpServer.bindSecure(
      'localhost',
      0,
      SecurityContext()
        ..useCertificateChain(_fixture('rsa_cert'))
        ..usePrivateKey(_fixture('rsa_key')),
    );
    server.listen((request) {
      requests++;
      if (request.uri.path == '/redirect') {
        request.response
          ..statusCode = HttpStatus.found
          ..headers.set('location', 'https://other.test/');
      }
      request.response.close();
    });
  });

  tearDown(() => server.close(force: true));

  HttpClient createClient(
    Map<String, Set<String>>? pins, {
    SecurityContext? context,
  }) {
    final client = AppSecurityHandler.pinnedHttpClient(
      pins: pins,
      context: context ?? trusted,
    );
    addTearDown(() => client.close(force: true));
    return client;
  }

  Future<int> get(HttpClient client, {String? url}) async {
    final request = await client.getUrl(
      Uri.parse(url ?? 'https://localhost:${server.port}/'),
    );
    final response = await request.close();
    await response.drain<void>();
    return response.statusCode;
  }

  final isBlocked = throwsA(isA<CertificatePinningException>());

  test('publicKeyPin matches openssl', () {
    for (final (name, pin) in [
      ('rsa_cert', _rsaPin),
      ('ec_cert', _ecPin),
      ('v1_cert', _v1Pin),
    ]) {
      final pem = File(_fixture(name)).readAsStringSync();
      expect(publicKeyPin(_derFromPem(pem)), pin);
    }
  });

  test('publicKeyPin refuses what is not a whole certificate', () {
    final notRead = throwsFormatException;
    for (final name in ['rsa_cert', 'ec_cert', 'v1_cert']) {
      final der = _derFromPem(File(_fixture(name)).readAsStringSync());
      for (var length = 0; length < der.length; length++) {
        final part = Uint8List.sublistView(der, 0, length);
        expect(() => publicKeyPin(part), notRead, reason: '$name $length');
      }
      expect(() => publicKeyPin(Uint8List.fromList([...der, 0])), notRead);
    }
    for (final bytes in [
      List.filled(64, 0),
      [0x30, 0x80, 0, 0], // No length.
      [0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      [0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0],
    ]) {
      expect(() => publicKeyPin(Uint8List.fromList(bytes)), notRead);
    }
  });

  test('publicKeyPin gives a pin or a FormatException, whatever it gets', () {
    final der = _derFromPem(File(_fixture('ec_cert')).readAsStringSync());
    final random = Random(1);
    for (var i = 0; i < 20000; i++) {
      final changed = Uint8List.fromList(der);
      for (var j = 0; j <= i % 3; j++) {
        changed[random.nextInt(der.length)] = random.nextInt(256);
      }
      try {
        publicKeyPin(changed);
      } on FormatException {
        // Any other error fails the test.
      }
    }
  });

  test('connects when a pin matches, including a backup pin', () async {
    expect(
      await get(
        createClient({
          'LOCALHOST': {_ecPin, _rsaPin},
        }),
      ),
      200,
    );
  });

  test('blocks a trusted certificate with another key', () async {
    final client = createClient({
      'localhost': {_ecPin},
    });
    await expectLater(get(client), isBlocked);
    expect(requests, 0);
  });

  test('still rejects an untrusted certificate with the right key', () async {
    final client = createClient({
      'localhost': {_rsaPin},
    }, context: SecurityContext());
    await expectLater(
      get(client),
      throwsA(
        allOf(
          isA<HandshakeException>(),
          isNot(isA<CertificatePinningException>()),
        ),
      ),
    );
    expect(requests, 0);
  });

  test('blocks other hosts, plain http, redirects and proxies', () async {
    final client = createClient({
      'localhost': {_rsaPin},
    });
    await expectLater(get(client, url: 'https://other.test/'), isBlocked);
    await expectLater(
      get(client, url: 'http://localhost:${server.port}/'),
      isBlocked,
    );
    await expectLater(
      get(client, url: 'https://localhost:${server.port}/redirect'),
      isBlocked,
    );
    expect(requests, 1, reason: 'only the redirect itself');

    final proxied = createClient({
      'localhost': {_rsaPin},
    })..findProxy = (_) => 'PROXY localhost:${server.port}';
    await expectLater(get(proxied), isBlocked);
    expect(requests, 1);
  });

  test('a pin replaces no other check of the certificate', () async {
    // Both have the pinned key. One is expired, the other is for another host.
    for (final name in ['expired_cert', 'other_host_cert']) {
      final wrong = await HttpServer.bindSecure(
        'localhost',
        0,
        SecurityContext()
          ..useCertificateChain(_fixture(name))
          ..usePrivateKey(_fixture('ec_key')),
      );
      addTearDown(() => wrong.close(force: true));
      wrong.listen((_) => fail('$name was accepted'), onError: (_) {});
      final pem = File(_fixture(name)).readAsStringSync();
      expect(publicKeyPin(_derFromPem(pem)), _ecPin);
      final client =
          createClient(
              {
                'localhost': {_ecPin},
              },
              context: SecurityContext()
                ..setTrustedCertificates(_fixture(name)),
            )
            // The client does not ask it when the package connects.
            ..badCertificateCallback = (_, _, _) => true;
      await expectLater(
        get(client, url: 'https://localhost:${wrong.port}/'),
        throwsA(isA<HandshakeException>()),
        reason: name,
      );
    }
  });

  test('each host only accepts its own key', () async {
    final client = createClient({
      'localhost': {_ecPin},
      'other.test': {_rsaPin},
    });
    await expectLater(get(client), isBlocked);
    expect(requests, 0);
  });

  test('is an ordinary client without pins', () async {
    expect(await get(createClient(null)), 200);
  });

  group('authorities', () {
    late HttpServer cdn;
    late int cdnRequests;
    final ca = File(_fixture('ca_cert')).readAsStringSync();
    final otherCa = File(_fixture('ec_cert')).readAsStringSync();

    // Serves a certificate issued by ca_cert.
    setUp(() async {
      cdnRequests = 0;
      cdn = await HttpServer.bindSecure(
        'localhost',
        0,
        SecurityContext()
          ..useCertificateChain(_fixture('issued_cert'))
          ..usePrivateKey(_fixture('issued_key')),
      );
      cdn.listen((request) {
        cdnRequests++;
        request.response.close();
      });
    });

    tearDown(() => cdn.close(force: true));

    Future<int> connect({
      required String authority,
      Map<String, Set<String>>? pins,
    }) {
      final client = AppSecurityHandler.pinnedHttpClient(
        pins: pins,
        authorities: {'LOCALHOST': authority},
      );
      addTearDown(() => client.close(force: true));
      return get(client, url: 'https://localhost:${cdn.port}/');
    }

    test('accepts any key issued by a listed authority', () async {
      expect(await connect(authority: ca), 200);
      expect(await connect(authority: '$otherCa\n$ca'), 200);
    });

    test('a pin can have any form of base64', () async {
      final pem = File(_fixture('issued_cert')).readAsStringSync();
      final pin = publicKeyPin(_derFromPem(pem));
      // This one differs in the form for URLs.
      expect(pin, allOf(contains('+'), contains('/')));
      for (final form in [
        pin,
        base64Url.encode(base64.decode(pin)),
        pin.replaceAll('=', '%3D'),
      ]) {
        final pins = {
          'localhost': {form},
        };
        expect(
          await connect(authority: ca, pins: pins),
          200,
          reason: form,
        );
      }
    });

    test('blocks a certificate from another authority', () async {
      await expectLater(
        connect(authority: otherCa),
        throwsA(isA<HandshakeException>()),
      );
      expect(cdnRequests, 0);
    });

    test('a host with pins too must pass both checks', () async {
      final pem = File(_fixture('issued_cert')).readAsStringSync();
      final issuedPin = publicKeyPin(_derFromPem(pem));
      await expectLater(
        connect(
          authority: ca,
          pins: {
            'localhost': {_rsaPin},
          },
        ),
        isBlocked,
      );
      await expectLater(
        connect(
          authority: otherCa,
          pins: {
            'localhost': {issuedPin},
          },
        ),
        throwsA(isA<HandshakeException>()),
      );
      expect(cdnRequests, 0);
      expect(
        await connect(
          authority: ca,
          pins: {
            'localhost': {issuedPin},
          },
        ),
        200,
      );
    });

    test('each host keeps its own rule', () async {
      final client = AppSecurityHandler.pinnedHttpClient(
        pins: {
          'pinned.test': {_rsaPin},
        },
        authorities: {'localhost': ca},
      );
      addTearDown(() => client.close(force: true));
      expect(await get(client, url: 'https://localhost:${cdn.port}/'), 200);
      await expectLater(get(client, url: 'https://other.test/'), isBlocked);
    });

    test('rejects invalid values at once', () {
      for (final authorities in <Map<String, String>>[
        {},
        {'localhost': ''},
        {'localhost': 'assets/ca.pem'},
        {
          'localhost':
              '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----',
        },
        {'https://localhost': ca},
      ]) {
        expect(
          () => AppSecurityHandler.pinnedHttpClient(authorities: authorities),
          throwsArgumentError,
          reason: '$authorities',
        );
      }
      expect(
        () => AppSecurityHandler.pinnedHttpClient(
          authorities: {'localhost': ca},
          context: trusted,
        ),
        throwsArgumentError,
      );
    });
  });

  test('rejects invalid pins at once', () {
    for (final pins in <Map<String, Set<String>>>[
      {},
      {'localhost': {}},
      {
        'localhost': {'sha256/$_rsaPin'},
      },
      {
        'localhost': {'AAAA'},
      },
      {
        'https://localhost': {_rsaPin},
      },
      {
        'localhost/path': {_rsaPin},
      },
      {
        '*.localhost': {_rsaPin},
      },
    ]) {
      expect(() => createClient(pins), throwsArgumentError, reason: '$pins');
    }
  });

  test('works under dio', () async {
    Future<Response<void>> send(String pin) {
      final dio = Dio(
        BaseOptions(
          baseUrl: 'https://localhost:${server.port}',
          connectTimeout: const Duration(seconds: 5),
        ),
      );
      addTearDown(() => dio.close(force: true));
      dio.httpClientAdapter = IOHttpClientAdapter(
        createHttpClient: () => createClient({
          'localhost': {pin},
        }),
      );
      return dio.post('/', data: {'token': 'secret'});
    }

    await expectLater(
      send(_ecPin),
      throwsA(
        isA<DioException>().having(
          (e) => e.error,
          'error',
          isA<CertificatePinningException>(),
        ),
      ),
    );
    expect(requests, 0);
    expect((await send(_rsaPin)).statusCode, 200);
  });
}
