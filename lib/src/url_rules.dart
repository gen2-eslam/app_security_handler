import 'package:flutter/foundation.dart';

import 'request_decision.dart';

/// What one value from outside must look like: a query parameter of a link, or a
/// field of a message from a web page.
///
/// ```dart
/// parameters: {
///   'page': ValueRule.integer(min: 1, max: 500),
///   'tab': ValueRule.oneOf({'open', 'done'}),
/// }
/// ```
///
/// A value is optional unless [required] is set.
class ValueRule {
  /// Accepts a text for which [test] returns true. If [test] throws, the value is
  /// rejected.
  ValueRule.custom(bool Function(String value) test, {this.required = false})
    : _test = test,
      _toText = _stringOnly,
      hasOwnEncoding = false;

  /// Accepts a whole number, written in the usual way: no `+`, spaces or leading
  /// zeros.
  factory ValueRule.integer({int min = 0, int? max, bool required = false}) {
    if (max != null && max < min) {
      throw ArgumentError.value(max, 'max', 'Less than min');
    }
    return ValueRule._(
      (value) {
        if (!_integer.hasMatch(value)) return false;
        final number = int.tryParse(value);
        return number != null &&
            number >= min &&
            (max == null || number <= max);
      },
      (value) => value is int ? '$value' : null,
      required,
    );
  }

  /// Accepts true and false.
  factory ValueRule.boolean({bool required = false}) => ValueRule._(
    (value) => value == 'true' || value == 'false',
    (value) => value is bool ? '$value' : null,
    required,
  );

  /// Accepts exactly one of [values].
  factory ValueRule.oneOf(Set<String> values, {bool required = false}) {
    if (values.isEmpty) {
      throw ArgumentError.value(values, 'values', 'Nothing would be accepted');
    }
    return ValueRule._({...values}.contains, _stringOnly, required);
  }

  /// Accepts a text of at most [maxLength] characters. The whole text must match
  /// [pattern], also if the pattern has no `^` and `$`.
  factory ValueRule.text({
    RegExp? pattern,
    int maxLength = 200,
    bool required = false,
  }) {
    if (maxLength < 1) {
      throw ArgumentError.value(maxLength, 'maxLength', 'Must be at least 1');
    }
    // A pattern that matches only a part would let anything follow it.
    final whole = pattern == null
        ? null
        : RegExp(
            '^(?:${pattern.pattern})\$',
            caseSensitive: pattern.isCaseSensitive,
            unicode: pattern.isUnicode,
            dotAll: pattern.isDotAll,
          );
    return ValueRule._(
      (value) =>
          value.length <= maxLength && (whole == null || whole.hasMatch(value)),
      _stringOnly,
      required,
    );
  }

  /// Accepts a full https address on one of [hosts], for a parameter such as `next`
  /// that says where to go afterwards. Without this rule, a link to your app could
  /// send the user to any site (an open redirect).
  ///
  /// It checks the host and not the path.
  factory ValueRule.link({required Set<String> hosts, bool required = false}) {
    final allowed = validHosts(hosts);
    if (allowed.isEmpty) {
      throw ArgumentError.value(hosts, 'hosts', 'Nothing would be accepted');
    }
    return ValueRule._(
      (value) {
        final url = UrlParts.parse(value);
        return url != null &&
            isPlainUrlText(value) &&
            url.brokenRules(schemes: const {'https'}, hosts: allowed).isEmpty;
      },
      _stringOnly,
      required,
      hasOwnEncoding: true,
    );
  }

  ValueRule._(
    this._test,
    this._toText,
    this.required, {
    this.hasOwnEncoding = false,
  });

  static final _integer = RegExp(r'^(?:0|-?[1-9][0-9]{0,18})$');

  static String? _stringOnly(Object? value) => value is String ? value : null;

  final bool Function(String value) _test;
  final String? Function(Object? value) _toText;

  /// Whether a request without this value is rejected.
  final bool required;

  /// Whether the value may have % codes of its own, as an address does.
  @internal
  final bool hasOwnEncoding;

  @internal
  bool acceptsText(String value) {
    try {
      return _test(value);
    } catch (_) {
      // A rule that fails has not said yes.
      return false;
    }
  }

  /// The same for a value from JSON, which must also have the right type.
  @internal
  bool acceptsJson(Object? value) {
    final text = _toText(value);
    return text != null && acceptsText(text);
  }
}

/// An address, split without changing it.
///
/// [Uri.parse] repairs what it reads: it resolves `..`, turns `\` into `/` and removes
/// an empty user name. So it cannot tell that something was there.
@internal
class UrlParts {
  const UrlParts._({
    required this.scheme,
    required this.authority,
    required this.path,
    required this.query,
    required this.fragment,
  });

  /// Returns null if it has no scheme, or if programs could read the address in
  /// different ways.
  static UrlParts? parse(String text) {
    final match = _parts.firstMatch(text);
    if (match == null || _unreadable.hasMatch(text)) return null;
    final authority = match[2];
    final path = match[3]!;
    if ('${authority ?? ''}$path'.contains(r'\')) return null;
    return UrlParts._(
      scheme: match[1]!,
      authority: authority,
      path: path,
      query: match[4],
      fragment: match[5],
    );
  }

  static final _parts = RegExp(
    r'^([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$',
    dotAll: true,
  );

  /// Spaces and control characters, which some programs remove and others keep.
  static final _unreadable = RegExp(r'[\x00-\x20\x7f-\x9f]');

  final String scheme;

  /// Null if there is no `//`.
  final String? authority;
  final String path;
  final String? query;
  final String? fragment;

  /// Checks everything before the path. With no [hosts], the address must not have
  /// one either.
  Set<RejectionReason> brokenRules({
    required Set<String> schemes,
    required Set<String> hosts,
    Set<int> ports = const {},
    bool includeSubdomains = false,
  }) {
    final text = authority ?? '';
    final hostStart = text.lastIndexOf('@') + 1;
    final address = text.substring(hostStart);
    // An IPv6 address has more colons, and is never in the list of hosts.
    final colon = address.startsWith('[')
        ? address.indexOf(':', address.indexOf(']') + 1)
        : address.indexOf(':');
    final host = (colon < 0 ? address : address.substring(0, colon))
        .toLowerCase();
    final port = colon < 0 ? null : address.substring(colon + 1);

    final isHostAllowed = hosts.isEmpty
        ? host.isEmpty
        : hosts.contains(host) ||
              includeSubdomains &&
                  _hostName.hasMatch(host) &&
                  hosts.any((parent) => host.endsWith('.$parent'));
    return {
      if (!schemes.contains(scheme)) RejectionReason.scheme,
      if (hostStart > 0) RejectionReason.userInfo,
      if (!isHostAllowed) RejectionReason.host,
      if (port != null && !_isPortAllowed(port, ports)) RejectionReason.port,
    };
  }

  bool _isPortAllowed(String port, Set<int> ports) {
    final number = int.tryParse(port);
    // Written again, so that :0443 and :+443 are not accepted.
    return number != null &&
        '$number' == port &&
        (number == _defaultPorts[scheme] || ports.contains(number));
  }
}

const _defaultPorts = {'https': 443, 'http': 80};

final _hostName = RegExp(
  r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$',
);

/// Whether [text] has only the characters that an address may have, and whether each
/// `%` starts a code.
@internal
bool isPlainUrlText(String text) => _plainUrlText.hasMatch(text);

final _plainUrlText = RegExp(
  r"^(?:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]|%[0-9A-Fa-f]{2})*$",
);

/// Rejects mistakes early. A host with a star or a scheme would never match.
@internal
Set<String> validHosts(Set<String> hosts, {bool includeSubdomains = false}) {
  for (final host in hosts) {
    if (!_hostName.hasMatch(host)) {
      throw ArgumentError.value(
        host,
        'hosts',
        'Use a full host name in lower case, without a scheme, port or *',
      );
    }
    // With a name such as com, every site would be allowed.
    if (includeSubdomains &&
        (!host.contains('.') || _numericEnd.hasMatch(host))) {
      throw ArgumentError.value(host, 'hosts', 'Cannot include its subdomains');
    }
  }
  return Set.unmodifiable(hosts);
}

final _numericEnd = RegExp(r'\.[0-9]+$');

@internal
Set<int> validPorts(Set<int> ports) {
  for (final port in ports) {
    if (port < 1 || port > 65535) {
      throw ArgumentError.value(port, 'ports', 'Not a port');
    }
  }
  return Set.unmodifiable(ports);
}

/// Resolves the % codes in [text], or returns null if the result is not UTF-8 or has a
/// control character.
@internal
String? decodeUrlText(String text) {
  try {
    final decoded = Uri.decodeComponent(text);
    return _control.hasMatch(decoded) ? null : decoded;
  } on FormatException {
    return null;
  } on ArgumentError {
    return null;
  }
}

final _control = RegExp(r'[\x00-\x1f\x7f-\x9f]');

/// The text of [uri], or null if it cannot be written. [Uri] can be implemented by
/// others, so it may throw.
@internal
String? textOf(Uri uri) {
  try {
    return uri.toString();
  } catch (_) {
    return null;
  }
}

/// A decision for the rules that were broken, if any.
@internal
RequestDecision decide(RequestKind kind, Set<RejectionReason> reasons) =>
    reasons.isEmpty
    ? RequestDecision.allowed(kind)
    : RequestDecision.rejected(kind, reasons);

/// Checks the entries of a query or a message against [rules].
@internal
Set<RejectionReason> brokenValueRules<T>(
  Iterable<MapEntry<String, T>> entries,
  Map<String, ValueRule> rules, {
  required bool Function(ValueRule rule, T value) accepts,
  bool allowUnknown = false,
}) {
  final seen = <String>{};
  final reasons = <RejectionReason>{};
  for (final MapEntry(key: name, :value) in entries) {
    if (!seen.add(name)) reasons.add(RejectionReason.duplicateParameter);
    final rule = rules[name];
    if (rule == null) {
      if (!allowUnknown) reasons.add(RejectionReason.unknownParameter);
    } else if (!accepts(rule, value)) {
      reasons.add(RejectionReason.invalidParameter);
    }
  }
  if (rules.entries.any((e) => e.value.required && !seen.contains(e.key))) {
    reasons.add(RejectionReason.missingParameter);
  }
  return reasons;
}
