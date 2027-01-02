import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Thrown when the server's key does not match a pin, or when the client may not
/// connect to the address at all.
///
/// A certificate from an authority that is not listed fails the TLS handshake
/// itself, with a plain [HandshakeException]. Catch that class to handle both.
/// No request data has been sent in either case.
class CertificatePinningException extends HandshakeException {
  const CertificatePinningException(super.message);
}

/// What a server must present for one host.
class _HostRule {
  const _HostRule({this.pins, this.context});

  /// Accepted public keys, or null to accept any key.
  final Set<String>? pins;

  /// Trusts the pinned authorities only, or null for the default trust.
  final SecurityContext? context;
}

/// Creates an [HttpClient] that only connects to the hosts in [pins] and
/// [authorities]. With neither it is an ordinary [HttpClient].
HttpClient createPinnedHttpClient({
  Map<String, Set<String>>? pins,
  Map<String, String>? authorities,
  SecurityContext? context,
}) {
  final client = HttpClient(context: context);
  if (pins == null && authorities == null) return client;

  final rules = _createRules(pins, authorities, context);
  return client
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = (uri, proxyHost, _) =>
        _connect(uri, proxyHost, rules[uri.host]);
}

Future<ConnectionTask<Socket>> _connect(
  Uri uri,
  String? proxyHost,
  _HostRule? rule,
) async {
  if (!uri.isScheme('https')) {
    throw CertificatePinningException('Only https is allowed: ${uri.scheme}');
  }
  if (rule == null) {
    throw CertificatePinningException('Host is not pinned: ${uri.host}');
  }
  // Through a proxy, HttpClient does the TLS handshake itself, after this
  // function returns, so the server could not be checked here.
  if (proxyHost != null) {
    throw const CertificatePinningException('Proxies are not supported');
  }

  // The normal certificate checks run first, during the handshake. They also
  // enforce the pinned authorities.
  final task = await SecureSocket.startConnect(
    uri.host,
    uri.port,
    context: rule.context,
  );
  final pins = rule.pins;
  if (pins == null) return task;

  final socket = task.socket.then((socket) {
    final certificate = socket.peerCertificate;
    try {
      if (certificate != null && pins.contains(publicKeyPin(certificate.der))) {
        return socket;
      }
    } on FormatException {
      socket.destroy();
      throw CertificatePinningException('Unreadable certificate: ${uri.host}');
    }
    socket.destroy();
    throw CertificatePinningException('Public key mismatch: ${uri.host}');
  });
  return ConnectionTask.fromSocket(socket, task.cancel);
}

/// Rejects mistakes early. A typo would otherwise block every request.
Map<String, _HostRule> _createRules(
  Map<String, Set<String>>? pins,
  Map<String, String>? authorities,
  SecurityContext? context,
) {
  if (pins != null && pins.isEmpty) {
    throw ArgumentError.value(pins, 'pins', 'Use null to turn pinning off');
  }
  if (authorities != null && authorities.isEmpty) {
    throw ArgumentError.value(
      authorities,
      'authorities',
      'Use null to turn pinning off',
    );
  }
  if (authorities != null && context != null) {
    throw ArgumentError('Use either authorities or context, not both');
  }
  final pinsByHost = {
    for (final MapEntry(key: host, value: hostPins) in (pins ?? {}).entries)
      _validHost(host): hostPins.isEmpty
          ? throw ArgumentError.value(pins, 'pins', 'No pins for $host')
          : {for (final pin in hostPins) _validPin(pin)},
  };
  final contextByHost = {
    for (final MapEntry(key: host, value: pem) in (authorities ?? {}).entries)
      _validHost(host): _trustOnly(pem, host),
  };
  return {
    for (final host in {...pinsByHost.keys, ...contextByHost.keys})
      host: _HostRule(
        pins: pinsByHost[host],
        context: contextByHost[host] ?? context,
      ),
  };
}

SecurityContext _trustOnly(String pem, String host) {
  if (!pem.contains('-----BEGIN CERTIFICATE-----')) {
    throw ArgumentError.value(pem, 'authorities', 'No PEM certificate: $host');
  }
  try {
    return SecurityContext()..setTrustedCertificatesBytes(utf8.encode(pem));
  } on TlsException catch (error) {
    throw ArgumentError.value(pem, 'authorities', 'Invalid PEM: $error');
  }
}

String _validHost(String host) {
  final normalized = host.toLowerCase();
  // A star would never match, so every request would be blocked.
  if (Uri.tryParse('https://$normalized')?.host != normalized ||
      normalized.isEmpty ||
      normalized.contains('*')) {
    throw ArgumentError.value(
      host,
      'host',
      'Use a full host name without a scheme or *',
    );
  }
  return normalized;
}

String _validPin(String pin) {
  try {
    final hash = base64.decode(pin);
    // Written again, because base64 has more than one form and only this one is
    // compared.
    if (hash.length == 32) return base64.encode(hash);
  } on FormatException {
    // Reported below.
  }
  throw ArgumentError.value(pin, 'pins', 'Not a base64 SHA-256 hash');
}

/// The base64 SHA-256 hash of the public key (SubjectPublicKeyInfo) in a DER
/// encoded X.509 certificate.
///
/// Throws a [FormatException] if [der] does not have the structure of one.
String publicKeyPin(Uint8List der) {
  const integer = 0x02, bitString = 0x03, sequence = 0x30, version = 0xa0;

  // Where the content of the DER element at [offset] starts and ends. It must have
  // the [tag], and end before [limit].
  (int, int) element(int offset, int limit, int tag) {
    Never fail() =>
        throw FormatException('Not an X.509 certificate', null, offset);
    if (offset + 2 > limit || der[offset] != tag) fail();
    var length = der[offset + 1];
    var start = offset + 2;
    if (length >= 0x80) {
      final lengthBytes = length & 0x7f;
      // DER has no open length, and no certificate needs more than 4 bytes for it.
      if (lengthBytes == 0 || lengthBytes > 4 || start + lengthBytes > limit) {
        fail();
      }
      length = 0;
      for (var i = 0; i < lengthBytes; i++) {
        length = (length << 8) | der[start++];
      }
    }
    if (length > limit - start) fail();
    return (start, start + length);
  }

  final certificate = element(0, der.length, sequence);
  if (certificate.$2 != der.length) {
    throw const FormatException('Data after the certificate');
  }
  final (start, end) = element(certificate.$1, certificate.$2, sequence);
  var offset = start;
  if (offset < end && der[offset] == version) {
    offset = element(offset, end, version).$2;
  }
  // The serial number, signature, issuer, validity and subject.
  for (final tag in const [integer, sequence, sequence, sequence, sequence]) {
    offset = element(offset, end, tag).$2;
  }
  final (keyStart, keyEnd) = element(offset, end, sequence);
  // The algorithm and the key itself, and nothing else.
  final algorithm = element(keyStart, keyEnd, sequence);
  if (element(algorithm.$2, keyEnd, bitString).$2 != keyEnd) {
    throw const FormatException('Not a public key');
  }
  final publicKey = Uint8List.sublistView(der, offset, keyEnd);
  return base64.encode(sha256.convert(publicKey).bytes);
}
