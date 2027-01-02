import 'dart:convert';

import 'request_decision.dart';
import 'url_rules.dart';

/// Which pages a web view may open, and which messages those pages may send to the app.
///
/// ```dart
/// final shop = WebViewPolicy(
///   hosts: {'shop.example.com'},
///   messages: {
///     'openProduct': {'id': ValueRule.integer(required: true)},
///   },
/// );
/// ```
///
/// It is not connected to a web view. The app calls it from the callbacks of its web
/// view package, and it changes no setting. It also does not see the images, scripts
/// and other requests of a page.
class WebViewPolicy {
  /// Throws an [ArgumentError] if a rule has a mistake or cannot be safe.
  WebViewPolicy({
    required Set<String> hosts,
    this.allowHttp = false,
    Set<int> ports = const {},
    this.allowAboutBlank = false,
    Map<String, Map<String, ValueRule>> messages = const {},
    this.allowSubframes = false,
    this.maxMessageLength = 10000,
  }) : hosts = validHosts(hosts),
       ports = validPorts(ports),
       messages = Map.unmodifiable({
         for (final MapEntry(key: type, value: fields) in messages.entries)
           type: Map<String, ValueRule>.unmodifiable(fields),
       }) {
    if (hosts.isEmpty) {
      throw ArgumentError.value(hosts, 'hosts', 'No page would be allowed');
    }
    if (messages.values.any((fields) => fields.containsKey(_type))) {
      throw ArgumentError.value(messages, 'messages', '"$_type" is the type');
    }
    if (maxMessageLength < 1) {
      throw ArgumentError.value(
        maxMessageLength,
        'maxMessageLength',
        'Must be at least 1',
      );
    }
  }

  static const _type = 'type';

  /// Full host names. Subdomains are not included.
  final Set<String> hosts;

  /// Also allows http. Others in the network can then change the page and send every
  /// message that it may send. Use it only for a server on your own computer.
  final bool allowHttp;

  /// Allowed besides 443, and 80 with [allowHttp].
  final Set<int> ports;

  /// Also lets the web view open the empty page `about:blank`.
  final bool allowAboutBlank;

  /// The messages that a page may send: the value of `type`, and the other fields that
  /// it may have. Other types and fields are rejected.
  final Map<String, Map<String, ValueRule>> messages;

  /// Also accepts messages from a page inside another page, or if it is not known
  /// whether it is one. The page around it can then be anybody's.
  final bool allowSubframes;

  /// A longer message is rejected without reading it.
  final int maxMessageLength;

  Set<String> get _schemes => {'https', if (allowHttp) 'http'};

  /// Checks the address of a page before the web view opens it.
  ///
  /// Only the scheme, host and port count. The path and query are your server's.
  RequestDecision checkNavigation(Uri url) {
    final text = textOf(url);
    return text == null
        ? RequestDecision.rejected(RequestKind.webNavigation, const {
            RejectionReason.malformed,
          })
        : checkNavigationText(text);
  }

  /// The same for a web view package that gives the address as text. Prefer it, because
  /// [Uri.parse] repairs an address that the web view may read in another way.
  RequestDecision checkNavigationText(String url) {
    final Set<RejectionReason> reasons;
    if (allowAboutBlank && url == 'about:blank') {
      reasons = const {};
    } else {
      reasons =
          UrlParts.parse(url)
              ?.brokenRules(schemes: _schemes, hosts: hosts, ports: ports) ??
          const {RejectionReason.malformed};
    }
    return decide(RequestKind.webNavigation, reasons);
  }

  /// Checks a message from JavaScript, for example `{"type": "openProduct", "id": 7}`.
  ///
  /// Take [origin] and [isMainFrame] from the web view itself. Never take them from the
  /// message, or from the address that the web view shows now: another frame may have
  /// sent it. Pass null for what the web view package does not tell you. Without an
  /// origin, a message is always rejected.
  RequestDecision checkMessage(
    String message, {
    required Uri? origin,
    required bool? isMainFrame,
  }) => decide(RequestKind.webMessage, {
    if (!_isOriginAllowed(origin) || !allowSubframes && isMainFrame != true)
      RejectionReason.origin,
    ..._brokenMessageRules(message),
  });

  bool _isOriginAllowed(Uri? origin) {
    final text = origin == null ? null : textOf(origin);
    final url = text == null ? null : UrlParts.parse(text);
    // An origin is only a scheme, a host and a port.
    return url != null &&
        (url.path.isEmpty || url.path == '/') &&
        url.query == null &&
        url.fragment == null &&
        url.brokenRules(schemes: _schemes, hosts: hosts, ports: ports).isEmpty;
  }

  Set<RejectionReason> _brokenMessageRules(String message) {
    if (message.length > maxMessageLength) {
      return const {RejectionReason.tooLong};
    }
    final Object? json;
    try {
      json = jsonDecode(message);
    } catch (_) {
      // Also if it is nested too deeply to be read.
      return const {RejectionReason.message};
    }
    if (json is! Map<String, Object?>) return const {RejectionReason.message};
    final fields = messages[json[_type]];
    if (fields == null) return const {RejectionReason.message};
    return brokenValueRules(
      json.entries.where((entry) => entry.key != _type),
      fields,
      accepts: (rule, value) => rule.acceptsJson(value),
    );
  }
}
