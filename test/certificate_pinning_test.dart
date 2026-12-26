import 'dart:convert';
import 'dart:io';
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
    for (final (name, pin) in [('rsa_cert', _rsaPin), ('ec_cert', _ecPin)]) {
      final pem = File(_fixture(name)).readAsStringSync();
      expect(publicKeyPin(_derFromPem(pem)), pin);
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
