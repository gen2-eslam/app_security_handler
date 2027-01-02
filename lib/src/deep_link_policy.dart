import 'request_decision.dart';
import 'url_rules.dart';

/// Which links may open a screen of the app.
///
/// ```dart
/// final links = DeepLinkPolicy(
///   schemes: {'https'},
///   hosts: {'example.com'},
///   paths: {'/account', '/orders/:id'},
/// );
/// if (links.checkText(text).isAllowed) router.go(Uri.parse(text).path);
/// ```
///
/// Nothing is checked until the app passes a link: the package does not see the links
/// that Android or iOS delivers. What is not listed is rejected.
///
/// An allowed link only has the expected form. Any app or web page can send it, so it
/// must never pay, delete or change something by itself.
class DeepLinkPolicy {
  /// Throws an [ArgumentError] if a rule has a mistake or cannot be safe.
  DeepLinkPolicy({
    required Set<String> schemes,
    Set<String> hosts = const {},
    required Set<String> paths,
    this.includeSubdomains = false,
    Set<int> ports = const {},
    Map<String, ValueRule> parameters = const {},
    this.allowUnknownParameters = false,
    this.allowFragment = false,
    this.maxLength = 2048,
  }) : schemes = _validSchemes(schemes),
       hosts = validHosts(hosts, includeSubdomains: includeSubdomains),
       paths = _validPaths(paths),
       ports = validPorts(ports),
       parameters = Map.unmodifiable(parameters) {
    if (hosts.isEmpty &&
        (schemes.contains('https') || schemes.contains('http'))) {
      throw ArgumentError.value(hosts, 'hosts', 'A web link needs a host');
    }
    if (maxLength < 1) {
      throw ArgumentError.value(maxLength, 'maxLength', 'Must be at least 1');
    }
  }

  /// In lower case, such as `https` or `myapp`.
  final Set<String> schemes;

  /// Full host names. If empty, a link must not have a host, as in `myapp:///orders`.
  /// In `myapp://orders/7` the host is `orders`.
  final Set<String> hosts;

  /// The whole path, and not only its start. `:name` stands for one part that is not
  /// empty, so `/orders/:id` allows `/orders/7` but not `/orders` or `/orders/7/edit`.
  ///
  /// Such a part may have letters, also non-Latin ones, digits and `-._~`.
  final Set<String> paths;

  /// Also allows every subdomain of [hosts]. Use it only if you control all of them,
  /// and never for a domain where others can get a name, such as `co.uk` or
  /// `github.io`.
  final bool includeSubdomains;

  /// Allowed besides the usual port of http and https.
  final Set<int> ports;

  /// The query parameters that a link may have, by name.
  final Map<String, ValueRule> parameters;

  /// Accepts parameters that are not in [parameters], such as those of a campaign. Your
  /// app must then ignore them.
  final bool allowUnknownParameters;

  /// Accepts the part after `#`, without checking what it says.
  final bool allowFragment;

  /// A longer link is rejected without reading it.
  final int maxLength;

  /// Checks a link that is already a [Uri], for example from go_router.
  ///
  /// Use [checkText] if you can get the text. [Uri.parse] has by then repaired the link
  /// and hidden a few things, such as `..`, `\` and a wrong `%` code. The link is still
  /// safe to use as this [link], because this is what was checked. It is not safe to
  /// pass on the original text.
  RequestDecision check(Uri link) {
    final text = textOf(link);
    return text == null
        ? RequestDecision.rejected(_kind, const {RejectionReason.malformed})
        : checkText(text);
  }

  /// Checks a link as Android or iOS delivered it.
  RequestDecision checkText(String link) => decide(_kind, _brokenRules(link));

  static const _kind = RequestKind.deepLink;

  Set<RejectionReason> _brokenRules(String text) {
    if (text.length > maxLength) return const {RejectionReason.tooLong};
    final url = UrlParts.parse(text);
    if (url == null) return const {RejectionReason.malformed};
    return {
      if (!isPlainUrlText(text)) RejectionReason.malformed,
      ...url.brokenRules(
        schemes: schemes,
        hosts: hosts,
        ports: ports,
        includeSubdomains: includeSubdomains,
      ),
      ?_brokenPathRule(url),
      ..._brokenQueryRules(url.query),
      if (url.fragment case final fragment?) ...[
        if (!allowFragment) RejectionReason.fragment,
        if (decodeUrlText(fragment) == null) RejectionReason.malformed,
      ],
    };
  }

  RejectionReason? _brokenPathRule(UrlParts url) {
    // With a host, no path means the same as /.
    final path = url.path.isEmpty && (url.authority ?? '').isNotEmpty
        ? '/'
        : url.path;
    if (!path.startsWith('/')) return RejectionReason.path;

    final segments = path.substring(1).split('/');
    for (final (index, segment) in segments.indexed) {
      final isLast = index == segments.length - 1;
      if (segment == '.' || segment == '..' || segment.isEmpty && !isLast) {
        return RejectionReason.malformed;
      }
      // A code for a plain character hides something, such as %2F for a slash, %2E for
      // a dot or %25 for the start of another code.
      if (_encodedAscii.hasMatch(segment) || decodeUrlText(segment) == null) {
        return RejectionReason.malformed;
      }
    }
    return paths.any((pattern) => _matches(pattern, segments))
        ? null
        : RejectionReason.path;
  }

  static bool _matches(String pattern, List<String> segments) {
    final expected = pattern.substring(1).split('/');
    if (expected.length != segments.length) return false;
    for (final (index, part) in expected.indexed) {
      final segment = segments[index];
      if (part.startsWith(':')
          ? !_variable.hasMatch(segment)
          : part != segment) {
        return false;
      }
    }
    return true;
  }

  Set<RejectionReason> _brokenQueryRules(String? query) {
    final entries = <MapEntry<String, String>>[];
    var isMalformed = false;
    for (final part
        in query == null || query.isEmpty
            ? const <String>[]
            : query.split('&')) {
      final equals = part.indexOf('=');
      final name = _decodeQuery(equals < 0 ? part : part.substring(0, equals));
      final value = _decodeQuery(equals < 0 ? '' : part.substring(equals + 1));
      if (name == null || name.isEmpty || value == null) {
        isMalformed = true;
        continue;
      }
      // A second round of decoding, by mistake, would give another value.
      if (_code.hasMatch(name) ||
          _code.hasMatch(value) &&
              !(parameters[name]?.hasOwnEncoding ?? false)) {
        isMalformed = true;
      }
      entries.add(MapEntry(name, value));
    }
    return {
      if (isMalformed) RejectionReason.malformed,
      ...brokenValueRules(
        entries,
        parameters,
        accepts: (rule, value) => rule.acceptsText(value),
        allowUnknown: allowUnknownParameters,
      ),
    };
  }

  /// A plus is a space here, as in [Uri.queryParameters].
  static String? _decodeQuery(String text) =>
      decodeUrlText(text.replaceAll('+', ' '));

  static final _encodedAscii = RegExp('%[0-7]');
  static final _code = RegExp('%[0-9A-Fa-f]{2}');
  static final _variable = RegExp(r'^(?:[A-Za-z0-9\-._~]|%[0-9A-Fa-f]{2})+$');
  static final _scheme = RegExp(r'^[a-z][a-z0-9+.-]*$');
  static final _pathPart = RegExp(
    r'^(?::[A-Za-z][A-Za-z0-9_]*|[A-Za-z0-9\-._~]+)$',
  );

  /// Their content is code, a file or an intent, and not a place in an app.
  static const _unsafeSchemes = {
    'javascript',
    'vbscript',
    'data',
    'file',
    'content',
    'blob',
    'filesystem',
    'about',
    'intent',
    'android-app',
  };

  static Set<String> _validSchemes(Set<String> schemes) {
    if (schemes.isEmpty) {
      throw ArgumentError.value(schemes, 'schemes', 'No link would be allowed');
    }
    for (final scheme in schemes) {
      if (!_scheme.hasMatch(scheme)) {
        throw ArgumentError.value(
          scheme,
          'schemes',
          'Use only the name in lower case, such as https',
        );
      }
      if (_unsafeSchemes.contains(scheme)) {
        throw ArgumentError.value(scheme, 'schemes', 'Not safe for a link');
      }
    }
    return Set.unmodifiable(schemes);
  }

  static Set<String> _validPaths(Set<String> paths) {
    if (paths.isEmpty) {
      throw ArgumentError.value(paths, 'paths', 'No link would be allowed');
    }
    for (final path in paths) {
      final parts = path.split('/');
      // The first part is before the first slash. An empty last one is a final slash.
      final isValid =
          parts.length > 1 &&
          parts.first.isEmpty &&
          parts.indexed.skip(1).every((entry) {
            final (index, part) = entry;
            return part.isEmpty
                ? index == parts.length - 1
                : part != '.' && part != '..' && _pathPart.hasMatch(part);
          });
      if (!isValid) {
        throw ArgumentError.value(
          path,
          'paths',
          'Use a full path such as /account or /orders/:id, without * or ?',
        );
      }
    }
    return Set.unmodifiable(paths);
  }
}
