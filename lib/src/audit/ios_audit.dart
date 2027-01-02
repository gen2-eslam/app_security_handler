import 'app_files.dart';
import 'audit_config.dart';
import 'finding.dart';
import 'xml_reader.dart';

/// Reads the plists and entitlements in the `ios` folder of the app.
///
/// They are the source, so what a build setting changes in the finished app is missing.
void auditIos(AppFiles files, AuditConfig config, AuditResults results) =>
    _IosAudit(files, config, results).run();

class _IosAudit {
  _IosAudit(this.files, this.config, this.results);

  final AppFiles files;
  final AuditConfig config;
  final AuditResults results;

  void run() {
    final found = files.below(
      '${files.root}/ios',
      (path) =>
          path.endsWith('.entitlements') ||
          RegExp(r'[/\\][^/\\]*Info[^/\\]*\.plist$').hasMatch(path) &&
              !path.endsWith('AppFrameworkInfo.plist') &&
              !path.endsWith('GoogleService-Info.plist'),
      skipped: (name) =>
          const {'Pods', 'build', '.symlinks', 'DerivedData'}.contains(name) ||
          name.startsWith('.') ||
          RegExp(
            r'(Tests|\.xcodeproj|\.xcworkspace|\.xcassets|\.framework|\.xcframework|'
            r'\.app|\.bundle)$',
          ).hasMatch(name),
    );
    var hasApp = false;
    for (final path in found) {
      final root = files.xml(path);
      if (root == null) {
        // It is a problem already, so do not say that it is missing too.
        hasApp = true;
        continue;
      }
      final file = files.shown(path);
      final Object? values;
      try {
        values = readPlist(root);
      } on XmlError catch (error) {
        results.problems.add('$file could not be read: $error');
        hasApp = true;
        continue;
      }
      if (values is! Map<String, PlistValue>) {
        results.problems.add('$file could not be read: it has no dictionary');
        hasApp = true;
        continue;
      }
      results.inputs.add(file);
      if (path.endsWith('.entitlements')) {
        _entitlements(values, file);
      } else {
        if (values['CFBundlePackageType']?.value != 'XPC!' &&
            !values.containsKey('NSExtension') &&
            !values.containsKey('EXAppExtensionAttributes')) {
          hasApp = true;
        }
        _info(values, file);
      }
    }
    if (!hasApp) {
      results.problems.add('There is no Info.plist of an iOS app in ios');
    }
  }

  void _info(Map<String, PlistValue> info, String file) {
    void add(
      String id,
      int line,
      String subject, {
      String? detail,
      Confidence confidence = Confidence.confirmed,
    }) => results.add(
      Finding(
        id,
        subject: subject,
        detail: detail,
        file: file,
        line: line,
        confidence: confidence,
      ),
    );

    // Only the finished app has the value of an Xcode setting.
    void checkKnown(String key, PlistValue? value) {
      if (value?.value case final String text
          when text.contains(r'$(') || text.contains(r'${')) {
        results.problems.add('$file: $key has the value of an Xcode setting');
      }
    }

    void flag(
      String key,
      String id,
      Map<String, PlistValue> from, {
      Confidence confidence = Confidence.confirmed,
    }) {
      final value = from[key];
      checkKnown(key, value);
      if (value != null && value.isOn) {
        add(id, value.line, file, confidence: confidence);
      }
    }

    final transport = info['NSAppTransportSecurity']?.map ?? const {};
    // iOS ignores the general key if one of the narrower ones is there.
    if (!const [
      'NSAllowsArbitraryLoadsInWebContent',
      'NSAllowsArbitraryLoadsForMedia',
      'NSAllowsLocalNetworking',
    ].any(transport.containsKey)) {
      flag('NSAllowsArbitraryLoads', 'ios.ats.arbitrary_loads', transport);
    }
    flag(
      'NSAllowsArbitraryLoadsInWebContent',
      'ios.ats.web_content',
      transport,
    );
    flag('NSAllowsArbitraryLoadsForMedia', 'ios.ats.media', transport);
    flag(
      'NSAllowsLocalNetworking',
      'ios.ats.local_network',
      transport,
      confidence: Confidence.review,
    );
    final domains = transport['NSExceptionDomains']?.map ?? const {};
    for (final MapEntry(key: domain, value: rules) in domains.entries) {
      final http = rules.map['NSExceptionAllowsInsecureHTTPLoads'];
      checkKnown('NSExceptionAllowsInsecureHTTPLoads', http);
      if (http != null && http.isOn) {
        add('ios.ats.domain_http', http.line, domain);
      }
      final version = rules.map['NSExceptionMinimumTLSVersion'];
      checkKnown('NSExceptionMinimumTLSVersion', version);
      if (const {'TLSv1.0', 'TLSv1.1'}.contains(version?.value)) {
        add('ios.ats.weak_tls', version!.line, domain);
      }
    }

    for (final type in info['CFBundleURLTypes']?.list ?? const <PlistValue>[]) {
      for (final scheme
          in type.map['CFBundleURLSchemes']?.list ?? const <PlistValue>[]) {
        add(
          'ios.url_scheme',
          scheme.line,
          '${scheme.value}:',
          confidence: Confidence.review,
        );
      }
    }
    flag('UIFileSharingEnabled', 'ios.file_sharing', info);
    flag(
      'LSSupportsOpeningDocumentsInPlace',
      'ios.documents_in_place',
      info,
      confidence: Confidence.review,
    );

    final expected = config.expectedPermissions['ios'];
    for (final MapEntry(:key, :value) in info.entries) {
      if (!key.startsWith('NS') || !key.contains('UsageDescription')) continue;
      final text = value.value;
      if (text is String && text.trim().isEmpty) {
        add('ios.usage_description.empty', value.line, key);
      }
      if (expected == null) {
        add(
          'ios.usage_description',
          value.line,
          key,
          confidence: Confidence.review,
        );
      } else if (!expected.contains(key)) {
        add('ios.permission.unexpected', value.line, key);
      }
    }

    final extension = info['NSExtension'] ?? info['EXAppExtensionAttributes'];
    if (extension != null) {
      final point =
          extension.map['NSExtensionPointIdentifier'] ??
          extension.map['EXExtensionPointIdentifier'];
      add(
        'ios.extension',
        extension.line,
        file,
        detail: point?.value is String ? point!.value as String : null,
        confidence: Confidence.review,
      );
    }
  }

  void _entitlements(Map<String, PlistValue> values, String file) {
    // By its name only. Which build uses the file is in the Xcode project.
    final isDebug = file.split('/').last.toLowerCase().contains('debug');
    void add(String id, int line, String subject, {bool isReview = false}) =>
        results.add(
          Finding(
            id,
            subject: subject,
            file: file,
            line: line,
            detail: isDebug
                ? 'the name of the file says it is for debug'
                : null,
            confidence: isReview || isDebug
                ? Confidence.review
                : Confidence.confirmed,
            severity: isDebug ? Severity.info : null,
          ),
        );

    List<PlistValue> list(String key) =>
        values[key]?.list ?? const <PlistValue>[];

    for (final domain in list('com.apple.developer.associated-domains')) {
      final text = '${domain.value}';
      final service = text.split('?').first;
      if (RegExp(
        r'\?(.*&)?mode=(developer|developer\+managed|managed\+developer)\b',
      ).hasMatch(text)) {
        add('ios.associated_domain.developer_mode', domain.line, service);
      }
      final host = service.split(':').last.toLowerCase();
      if (host.startsWith('*.')) {
        add(
          'ios.associated_domain.wildcard',
          domain.line,
          service,
          isReview: true,
        );
      }
      // A variable of Xcode has no host to compare.
      if (!host.contains(r'$(') &&
          !(config.expectedHosts?.contains(host) ?? true)) {
        add('ios.associated_domain.unexpected', domain.line, service);
      }
    }
    for (final group in list('com.apple.security.application-groups')) {
      add('ios.app_group', group.line, '${group.value}', isReview: true);
    }
    for (final group in list('keychain-access-groups')) {
      add('ios.keychain_group', group.line, '${group.value}', isReview: true);
    }
    for (final key in ['get-task-allow', 'com.apple.security.get-task-allow']) {
      final value = values[key];
      if (value != null && value.isOn) {
        add('ios.get_task_allow', value.line, file);
      }
    }
  }
}

/// A value of a plist, and where it is.
class PlistValue {
  const PlistValue(this.value, this.line);

  /// A `String`, `bool`, `List<PlistValue>` or `Map<String, PlistValue>`.
  final Object value;
  final int line;

  /// Apple also reads a text or a number as yes.
  bool get isOn =>
      value == true ||
      value is String &&
          const {'yes', 'true', '1'}.contains((value as String).toLowerCase());

  Map<String, PlistValue> get map => value is Map<String, PlistValue>
      ? value as Map<String, PlistValue>
      : const {};

  List<PlistValue> get list =>
      value is List<PlistValue> ? value as List<PlistValue> : const [];
}

/// The value in a `<plist>`. Throws [XmlError] if it has another shape.
Object readPlist(XmlElement root) {
  if (root.name != 'plist' || root.children.length != 1) {
    throw XmlError('It is not a plist', root.line);
  }
  return _plistValue(root.children.single).value;
}

PlistValue _plistValue(XmlElement element) {
  final Object value;
  switch (element.name) {
    case 'true':
      value = true;
    case 'false':
      value = false;
    case 'string' || 'integer' || 'real' || 'date' || 'data':
      value = element.text;
    case 'array':
      value = [for (final each in element.children) _plistValue(each)];
    case 'dict':
      final values = <String, PlistValue>{};
      final children = element.children;
      for (var index = 0; index < children.length; index += 2) {
        if (children[index].name != 'key' || index + 1 >= children.length) {
          throw XmlError('A key has no value', children[index].line);
        }
        final key = children[index].text;
        if (values.containsKey(key)) {
          throw XmlError('A key is there twice', children[index].line);
        }
        values[key] = _plistValue(children[index + 1]);
      }
      value = values;
    default:
      throw XmlError('A value has no known type', element.line);
  }
  return PlistValue(value, element.line);
}
