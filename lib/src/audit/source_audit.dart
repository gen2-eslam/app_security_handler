import 'app_files.dart';
import 'finding.dart';

/// Searches the source code of the app for known mistakes.
///
/// It compares text and does not understand the code, so it misses things and is wrong
/// at times. It never repeats a line of the source, which can have a secret.
void auditSource(AppFiles files, AuditResults results, Set<String> platforms) {
  void add(String id, String path, String text, int at, [String? detail]) =>
      results.add(
        Finding(
          id,
          subject: files.shown(path),
          detail: detail,
          file: files.shown(path),
          line: '\n'.allMatches(text.substring(0, at)).length + 1,
          confidence: Confidence.heuristic,
        ),
      );

  final dart = files.below(
    '${files.root}/lib',
    (path) =>
        path.endsWith('.dart') &&
        !RegExp(r'\.(g|freezed|mocks|gr|config)\.dart$').hasMatch(path),
  );
  final native = [
    if (platforms.contains('android'))
      ...files.below(
        '${files.root}/android/app/src',
        (path) => path.endsWith('.kt') || path.endsWith('.java'),
        skipped: _isNotOfTheApp,
      ),
    if (platforms.contains('ios'))
      ...files.below(
        '${files.root}/ios',
        (path) => path.endsWith('.swift'),
        skipped: _isNotOfTheApp,
      ),
  ].where((path) => !path.contains('GeneratedPluginRegistrant')).toList();
  results.inputs.add('${dart.length + native.length} source files');

  var isStarted = false;
  for (final path in [...dart, ...native]) {
    final source = files.text(path);
    if (source == null) continue;
    final text = withoutComments(source);
    for (final MapEntry(key: id, value: patterns) in _patterns.entries) {
      for (final pattern in patterns) {
        for (final match in pattern.allMatches(text)) {
          add(id, path, text, match.start);
        }
      }
    }
    for (final match in _httpUrl.allMatches(text)) {
      final host = match.group(1)!;
      if (_isHarmless(host)) continue;
      add(
        'source.http_url',
        path,
        text,
        match.start,
        host.startsWith(r'$') || host.startsWith(r'\')
            ? 'the host is a variable'
            : host,
      );
    }
    for (final match in _call.allMatches(text)) {
      final name = match.group(1)!;
      final arguments = _argumentsAt(text, match.end);
      final id = name.startsWith('PendingIntent')
          ? arguments.contains(RegExp('FLAG_(IM)?MUTABLE'))
                ? null
                : 'source.android.pending_intent_flag'
          : name == 'registerReceiver'
          // Without a receiver it only reads the last broadcast.
          ? arguments.contains('EXPORTED') ||
                    arguments.trimLeft().startsWith('null') ||
                    text.substring(0, match.start).endsWith('fun ')
                ? null
                : 'source.android.receiver_flag'
          : _secret.hasMatch(arguments.replaceAll(_plainText, ''))
          ? 'source.log.secret'
          : null;
      if (id != null) add(id, path, text, match.start);
    }
    for (final (script, bridge) in _bridges) {
      final at = bridge.firstMatch(text);
      if (at != null && script.hasMatch(text)) {
        add('source.webview.js_bridge', path, text, at.start);
      }
    }
    isStarted |=
        path.endsWith('.dart') &&
        text.contains('package:app_security_handler/') &&
        RegExp(r'\.\s*(initialize|configure)\s*\(').hasMatch(text);
  }
  if (!isStarted) {
    results.add(
      Finding(
        'source.package.not_started',
        subject: 'lib',
        confidence: Confidence.heuristic,
      ),
    );
  }
  _buildScripts(files, add);
}

void _buildScripts(
  AppFiles files,
  void Function(String id, String path, String text, int at) add,
) {
  final script = RegExp(
    r'(\.(sh|ya?ml|gradle|kts|env|json|xcconfig|ps1|bat)|Fastfile|Makefile|'
    r'[/\\]\.env[^/\\]*)$',
  );
  bool isSkipped(String name) =>
      name != '.github' &&
      (name.startsWith('.') || _isNotOfTheApp(name) || name == 'assets');
  final testing = RegExp(
    r'''SECURITY_MODE["']?\s{0,9}[=:]\s{0,9}["']?testing''',
  );
  for (final path in files.below(
    files.root,
    script.hasMatch,
    skipped: isSkipped,
  )) {
    final text = files.text(path);
    if (text == null) continue;
    for (final match in testing.allMatches(text)) {
      final line = text.substring(
        match.start == 0 ? 0 : text.lastIndexOf('\n', match.start - 1) + 1,
        match.start,
      );
      if (line.trimLeft().startsWith('#')) continue;
      add('source.build.testing_mode', path, text, match.start);
    }
  }
}

bool _isNotOfTheApp(String name) =>
    const {
      'build',
      'Pods',
      'DerivedData',
      'node_modules',
      'test',
      'androidTest',
      'testDebug',
      'testRelease',
      'integration_test',
    }.contains(name) ||
    name.startsWith('.') ||
    name.endsWith('Tests');

final _patterns = <String, List<RegExp>>{
  'source.tls.accept_all': [
    RegExp(
      r'\b(?:badCertificateCallback|onBadCertificate)\s*[=:]\s*\(*[^)=;{}]{0,200}\)?'
      r'\s*(?:=>\s*true\b|\{[^}]{0,300}?\breturn\s+true\b)',
    ),
  ],
  'source.android.mutable_pending_intent': [RegExp(r'\bFLAG_MUTABLE\b')],
  'source.android.world_readable': [
    RegExp(r'\bMODE_WORLD_(?:READABLE|WRITEABLE)\b'),
  ],
  'source.webview.file_access': [
    RegExp(
      r'\bsetAllow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)'
      r'\s*\(\s*true\b',
    ),
    RegExp(
      r'\ballow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)'
      r'\s*[=:]\s*true\b',
    ),
  ],
  'source.webview.ssl_error': [
    RegExp(r'\bonReceivedSslError\b[\s\S]{0,600}?\.\s*proceed\s*\('),
    RegExp(r'\bServerTrustAuthResponseAction\.PROCEED\b'),
  ],
};

final _httpUrl = RegExp(
  r'''\bhttp://(?:[^\s/@"'`]{1,200}@)?([^\s/:?#"'`<>]+)''',
);

/// Hosts on the same computer or network, in examples, and names that are no address.
bool _isHarmless(String host) => RegExp(
  r'^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[|'
  r'([\w-]+\.)*example(\.(com|org|net))?$|.*\.(test|localhost|example|invalid)$|'
  r'schemas\.|www\.w3\.org$|ns\.adobe\.com$|xmlpull\.org$|www\.apple\.com$|'
  r'www\.apache\.org$)',
  caseSensitive: false,
).hasMatch(host);

final _call = RegExp(
  r'\b(PendingIntent\s*\.\s*get(?:Activity|Activities|Broadcast|Service|'
  r'ForegroundService)|registerReceiver|print|debugPrint|println|log|NSLog|os_log|'
  r'Log\.(?:v|d|i|w|e|wtf)|[lL]ogger\.\w+)\s*\(',
);

/// A word for a secret at the start of a name or of a part of it.
final _secret = RegExp(
  r'(?:\b|_|[a-z](?=[A-Z]))(?:[pP]assword|[pP]asswd|[pP]asscode|[sS]ecret|'
  r'[tT]oken|[aA]pi_?[kK]ey|[pP]rivate_?[kK]ey|[cC]redentials?)s?(?![a-z])',
);

/// Text without a variable in it says nothing about a value.
final _plainText = RegExp(
  r'"[^"$\\\n]*"|'
  r"'[^'$\\\n]*'",
);

final _bridges = [
  (
    RegExp(r'\bJavaScriptMode\.unrestricted\b'),
    RegExp(r'\b(?:addJavaScriptChannel|javascriptChannels)\b'),
  ),
  (
    RegExp(
      r'\bsetJavaScriptEnabled\s*\(\s*true\b|\bjavaScriptEnabled\s*=\s*true\b',
    ),
    RegExp(r'\baddJavascriptInterface\b'),
  ),
];

/// The arguments of a call, from after its `(`. At most 2000 characters.
String _argumentsAt(String text, int start) {
  var depth = 1;
  final end = start + 2000 < text.length ? start + 2000 : text.length;
  for (var at = start; at < end; at++) {
    final character = text[at];
    if (character == '(') depth++;
    if (character == ')' && --depth == 0) return text.substring(start, at);
  }
  return text.substring(start, end);
}

/// The source with a space for each character of a comment, so that lines stay the same.
String withoutComments(String source) {
  final token = RegExp(
    // Texts come first, because http:// in one is not a comment.
    r'"""[\s\S]*?"""|'
    "'''[\\s\\S]*?'''|"
    r'"(?:\\.|[^"\\\n])*"|'
    r"'(?:\\.|[^'\\\n])*'|"
    r'//[^\n]*|/\*[\s\S]*?\*/',
  );
  return source.replaceAllMapped(token, (match) {
    final text = match[0]!;
    return text.startsWith('/') ? text.replaceAll(RegExp(r'[^\n]'), ' ') : text;
  });
}
