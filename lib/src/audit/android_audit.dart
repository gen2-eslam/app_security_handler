import 'android_inputs.dart';
import 'audit_config.dart';
import 'finding.dart';
import 'xml_reader.dart';

/// Who can get a permission.
enum _Access { everyone, asksUser, protected, unknown }

/// Permissions of Android that every app gets without a question. The ones that are
/// not here and not in [_protected] are `unknown`, and so never safe.
const _normal = {
  'ACCESS_NETWORK_STATE',
  'ACCESS_WIFI_STATE',
  'BLUETOOTH',
  'CHANGE_NETWORK_STATE',
  'CHANGE_WIFI_STATE',
  'FOREGROUND_SERVICE',
  'INTERNET',
  'MODIFY_AUDIO_SETTINGS',
  'NFC',
  'QUERY_ALL_PACKAGES',
  'RECEIVE_BOOT_COMPLETED',
  'SCHEDULE_EXACT_ALARM',
  'SET_ALARM',
  'USE_BIOMETRIC',
  'VIBRATE',
  'WAKE_LOCK',
};

/// Permissions that only Android, Google Play services or adb have.
final _protected = RegExp(
  r'^(android\.permission\.(BIND_\w+|DUMP|INSTALL_PACKAGES|DELETE_PACKAGES|'
  r'WRITE_SECURE_SETTINGS|MANAGE_DOCUMENTS|BROADCAST_SMS|BROADCAST_WAP_PUSH|'
  r'MODIFY_PHONE_STATE|INTERACT_ACROSS_USERS|INTERACT_ACROSS_USERS_FULL|'
  r'START_VIEW_PERMISSION_USAGE|UPDATE_DEVICE_STATS|MEDIA_CONTENT_CONTROL)|'
  r'com\.google\.android\.c2dm\.permission\.SEND|'
  r'com\.google\.android\.gms\.auth\.api\.signin\.permission\.REVOCATION_NOTIFICATION)$',
);

/// Permissions of Android that need the user, or that Google Play asks about.
const _sensitive = {
  'ACCESS_BACKGROUND_LOCATION',
  'ACCESS_COARSE_LOCATION',
  'ACCESS_FINE_LOCATION',
  'ACTIVITY_RECOGNITION',
  'ANSWER_PHONE_CALLS',
  'BODY_SENSORS',
  'CALL_PHONE',
  'CAMERA',
  'GET_ACCOUNTS',
  'MANAGE_EXTERNAL_STORAGE',
  'PACKAGE_USAGE_STATS',
  'PROCESS_OUTGOING_CALLS',
  'QUERY_ALL_PACKAGES',
  'READ_CALENDAR',
  'READ_CALL_LOG',
  'READ_CONTACTS',
  'READ_EXTERNAL_STORAGE',
  'READ_MEDIA_AUDIO',
  'READ_MEDIA_IMAGES',
  'READ_MEDIA_VIDEO',
  'READ_PHONE_NUMBERS',
  'READ_PHONE_STATE',
  'READ_SMS',
  'RECEIVE_MMS',
  'RECEIVE_SMS',
  'RECORD_AUDIO',
  'REQUEST_INSTALL_PACKAGES',
  'SEND_SMS',
  'SYSTEM_ALERT_WINDOW',
  'WRITE_CALENDAR',
  'WRITE_CALL_LOG',
  'WRITE_CONTACTS',
  'WRITE_EXTERNAL_STORAGE',
  'WRITE_SETTINGS',
};

void auditAndroid(
  AndroidInput input,
  AuditConfig config,
  AuditResults results,
) => _AndroidAudit(input, config, results).run();

class _AndroidAudit {
  _AndroidAudit(this.input, this.config, this.results);

  final AndroidInput input;
  final AuditConfig config;
  final AuditResults results;

  late final XmlElement manifest = input.manifest;
  late final String package = manifest['package'] ?? '';
  late final int? minSdk = _sdk('android:minSdkVersion');
  late final int? targetSdk = _sdk('android:targetSdkVersion');
  late final Map<String, String> declared = {
    for (final each in manifest.all('permission'))
      each['android:name'] ?? '': each['android:protectionLevel'] ?? 'normal',
  };

  int? _sdk(String name) =>
      int.tryParse(manifest.first('uses-sdk')?[name] ?? '');

  void run() {
    results.inputs.add(input.file);
    if (!input.isMerged) {
      results.problems.add(
        '${input.file} is the manifest in your source. What your packages add is '
        'missing. Build a release first.',
      );
    }
    final application = manifest.first('application');
    if (manifest.name != 'manifest' || application == null) {
      results.problems.add('${input.file} is not the manifest of an app');
      return;
    }
    _permissions();
    _application(application);
    _backup(application);
    _network(application);
    final off = _boolean(application, 'android:enabled') == false;
    for (final element in application.children) {
      if (const {
        'activity',
        'activity-alias',
        'receiver',
        'service',
        'provider',
      }.contains(element.name)) {
        _component(element, application, isAppOff: off);
      }
    }
  }

  void _add(
    String id,
    XmlElement element, {
    required String subject,
    String? detail,
    Confidence confidence = Confidence.confirmed,
    Severity? severity,
    String? file,
  }) => results.add(
    Finding(
      id,
      subject: subject,
      detail: detail,
      file: file ?? input.file,
      line: element.line,
      addedBy: input.addedBy['${element.name}#${element['android:name']}'],
      confidence: confidence,
      severity: severity,
    ),
  );

  /// Without these values there is no clean result.
  void _unknown(String attribute) => results.problems.add(
    '${input.file}: the value of $attribute could not be found',
  );

  /// The value, also if the manifest names a resource. [otherwise] without the
  /// attribute, and null if the value is not known.
  bool? _boolean(XmlElement element, String name, {bool? otherwise}) {
    final value = element[name];
    if (value == null) return otherwise;
    final all = value.startsWith('@')
        ? input.resources.values(value).toSet()
        : {value};
    if (all.length != 1) return null;
    return switch (all.single.toLowerCase()) {
      'true' || '0xffffffff' || '-1' || '1' => true,
      'false' || '0x0' || '0x00000000' || '0' => false,
      _ => null,
    };
  }

  /// The texts behind a value: itself, or every version of the resource it names.
  List<String> _texts(String value) {
    if (!value.startsWith('@')) return [value];
    final found = input.resources.values(value);
    return found.isEmpty ? [value] : found;
  }

  String _className(XmlElement element) {
    final name = element['android:name'] ?? '(without a name)';
    return name.startsWith('.')
        ? '$package$name'
        : name.contains('.') || package.isEmpty
        ? name
        : '$package.$name';
  }

  // Permissions.

  void _permissions() {
    for (final each in manifest.all('permission')) {
      final name = each['android:name'] ?? '(without a name)';
      final access = _accessOf(name);
      if (access == _Access.protected) continue;
      _add(
        'android.permission.weak_definition',
        each,
        subject: name,
        detail: access == _Access.asksUser
            ? 'The user can give it to every app'
            : access == _Access.everyone
            ? 'Every app gets it'
            : 'Its level is not known',
        confidence: access == _Access.unknown
            ? Confidence.review
            : Confidence.confirmed,
      );
    }

    final expected = config.expectedPermissions['android'];
    final seen = <String>{};
    for (final each in manifest.children) {
      if (!each.name.startsWith('uses-permission')) continue;
      final name = each['android:name'] ?? '(without a name)';
      // A permission that the app declares is its own.
      if (!seen.add(name) || declared.containsKey(name)) continue;
      if (expected != null) {
        if (!expected.contains(name)) {
          _add('android.permission.unexpected', each, subject: name);
        }
      } else if (name.startsWith('android.permission.') &&
          _sensitive.contains(name.split('.').last)) {
        _add(
          'android.permission.sensitive',
          each,
          subject: name,
          confidence: Confidence.review,
        );
      }
    }
  }

  _Access _accessOf(String? permission) {
    if (permission == null || permission.isEmpty) return _Access.everyone;
    if (declared[permission] case final level?) {
      final number = int.tryParse(level);
      if (number != null) {
        return switch (number & 0xf) {
          0 => _Access.everyone,
          1 => _Access.asksUser,
          2 || 3 || 4 => _Access.protected,
          _ => _Access.unknown,
        };
      }
      return switch (level.split('|').first.trim()) {
        'normal' => _Access.everyone,
        'dangerous' => _Access.asksUser,
        'signature' ||
        'signatureOrSystem' ||
        'internal' ||
        'knownSigner' => _Access.protected,
        _ => _Access.unknown,
      };
    }
    if (_protected.hasMatch(permission)) return _Access.protected;
    if (permission.startsWith('android.permission.')) {
      final name = permission.split('.').last;
      if (_normal.contains(name)) return _Access.everyone;
      if (_sensitive.contains(name)) return _Access.asksUser;
    }
    return _Access.unknown;
  }

  // The app as a whole.

  void _application(XmlElement application) {
    for (final (attribute, id) in [
      ('android:debuggable', 'android.debuggable'),
      ('android:testOnly', 'android.test_only'),
    ]) {
      final value = _boolean(application, attribute, otherwise: false);
      if (value == false) continue;
      if (value == null) _unknown(attribute);
      _add(
        id,
        application,
        subject: 'application',
        detail: value == null ? 'The value is not known' : null,
        confidence: value == null ? Confidence.review : Confidence.confirmed,
      );
    }
  }

  void _backup(XmlElement application) {
    void add(String id, {String? detail, Confidence? confidence}) => _add(
      id,
      application,
      subject: 'application',
      detail: detail,
      confidence: confidence ?? Confidence.confirmed,
    );

    final allowed = _boolean(
      application,
      'android:allowBackup',
      otherwise: true,
    );
    final extraction = application['android:dataExtractionRules'];
    final content = application['android:fullBackupContent'];
    if (allowed == false) {
      if (extraction == null && (targetSdk ?? 31) >= 31) {
        add('android.backup.device_transfer', confidence: Confidence.review);
      }
      return;
    }
    final confidence = allowed == null ? Confidence.review : null;
    if (extraction == null && (content == null || content == 'true')) {
      add(
        'android.backup.unrestricted',
        detail: allowed == null
            ? 'The value of allowBackup is not known'
            : application['android:allowBackup'] == null
            ? 'allowBackup is not set, and is on without a value'
            : null,
        confidence: confidence,
      );
      return;
    }

    final missing = <String>[];
    if (extraction == null) {
      missing.add('Android 12 and newer has no dataExtractionRules');
    } else {
      for (final (rules, _) in _xml(
        application,
        'android:dataExtractionRules',
      )) {
        for (final part in ['cloud-backup', 'device-transfer']) {
          if (rules.first(part)?.children.isEmpty ?? true) {
            missing.add('there are no rules for $part');
          }
        }
      }
    }
    if ((minSdk ?? 0) < 31) {
      if (content == null || content == 'true') {
        missing.add('Android 11 and older has no fullBackupContent');
      } else if (content != 'false') {
        for (final (rules, _) in _xml(
          application,
          'android:fullBackupContent',
        )) {
          if (rules.children.isEmpty) missing.add('fullBackupContent is empty');
        }
      }
    }
    if (missing.isEmpty) {
      add('android.backup.rules', confidence: Confidence.review);
    } else {
      add(
        'android.backup.partial_rules',
        detail: missing.toSet().join(', '),
        confidence: confidence,
      );
    }
  }

  /// The files that an attribute names. One that is not found becomes a finding.
  List<(XmlElement, String)> _xml(
    XmlElement element,
    String attribute, {
    String? subject,
  }) {
    final reference = element[attribute];
    if (reference == null) return const [];
    final before = results.problems.length;
    final found = input.resources.xml(reference);
    // A file that is there and broken is a problem of its own.
    if (found.isEmpty && results.problems.length == before) {
      _add(
        'android.resource.unresolved',
        element,
        subject: subject ?? attribute,
        detail: reference,
        confidence: Confidence.review,
      );
    }
    return found;
  }

  // Network.

  void _network(XmlElement application) {
    const attribute = 'android:networkSecurityConfig';
    final configs = _xml(application, attribute);
    if (configs.isEmpty && application[attribute] != null) _unknown(attribute);
    final byDefault = targetSdk == null ? null : targetSdk! < 28;
    // Android 7 and newer ignore usesCleartextTraffic if there is a config.
    if (application['android:networkSecurityConfig'] == null ||
        (minSdk ?? 24) < 24) {
      final allowed = _boolean(
        application,
        'android:usesCleartextTraffic',
        otherwise: byDefault,
      );
      if (allowed == true) {
        _add('android.cleartext.enabled', application, subject: 'application');
      } else if (allowed == null) {
        if (application['android:usesCleartextTraffic'] != null) {
          _unknown('android:usesCleartextTraffic');
          _add(
            'android.cleartext.enabled',
            application,
            subject: 'application',
            detail: 'The value is not known',
            confidence: Confidence.review,
          );
        } else {
          results.notes.add(
            '${input.file} has no targetSdkVersion, so it is not known if plain http is '
            'allowed.',
          );
        }
      }
    }
    for (final (config, file) in configs) {
      final base = config.first('base-config');
      final baseAllows = switch (base?['cleartextTrafficPermitted']) {
        null => byDefault ?? false,
        final value => value.toLowerCase() != 'false',
      };
      if (baseAllows) {
        _add(
          'android.cleartext.enabled',
          base ?? config,
          subject: 'base-config',
          file: file,
        );
      }
      if (base != null && _trustsUser(base)) {
        _add(
          'android.network.user_ca',
          base,
          subject: 'base-config',
          file: file,
        );
      }
      for (final domain in config.all('domain-config')) {
        _domain(domain, file, baseAllows: baseAllows, outer: baseAllows);
      }
    }
  }

  void _domain(
    XmlElement config,
    String file, {
    required bool baseAllows,
    required bool outer,
  }) {
    final own = config['cleartextTrafficPermitted'];
    final allows = own == null ? outer : own.toLowerCase() != 'false';
    for (final domain in config.all('domain')) {
      final name = domain.text.trim();
      if (allows && !baseAllows) {
        _add('android.cleartext.domain', domain, subject: name, file: file);
      }
      if (_trustsUser(config)) {
        _add('android.network.user_ca', domain, subject: name, file: file);
      }
    }
    for (final inner in config.all('domain-config')) {
      _domain(inner, file, baseAllows: baseAllows, outer: allows);
    }
  }

  bool _trustsUser(XmlElement config) => config
      .all('trust-anchors')
      .expand((each) => each.all('certificates'))
      .any((each) => each['src'] == 'user');

  // Components.

  void _component(
    XmlElement element,
    XmlElement application, {
    required bool isAppOff,
  }) {
    final name = _className(element);
    final isProvider = element.name == 'provider';
    if (isProvider) _provider(element, name);

    final filters = element.all('intent-filter').toList();
    final exported = _boolean(
      element,
      'android:exported',
      // Before Android 12 a filter opens a component that does not say it.
      otherwise: !isProvider && filters.isNotEmpty,
    );
    if (exported == false) return;
    if (exported == null) _unknown('android:exported');
    final isOff = isAppOff || _boolean(element, 'android:enabled') == false;
    final own = element['android:permission'];
    final inherited = own ?? application['android:permission'];
    final permissions = isProvider
        ? {
            element['android:readPermission'] ?? inherited,
            element['android:writePermission'] ?? inherited,
          }
        // An alias has only its own permission.
        : {element.name == 'activity-alias' ? own : inherited};
    final access = {for (final each in permissions) each: _accessOf(each)};
    final notes = [
      if (exported == null) 'the value of exported is not known',
      if (isOff) 'it is disabled until the app enables it',
    ];

    bool has(_Access wanted) => access.containsValue(wanted);

    if (isProvider) {
      for (final path in element.all('path-permission')) {
        final weak = {
          path['android:permission'],
          path['android:readPermission'],
          path['android:writePermission'],
        }.nonNulls.where((each) => _accessOf(each) != _Access.protected);
        if (weak.isEmpty) continue;
        _add(
          'android.provider.path_permission',
          path,
          subject: name,
          detail: weak.join(', '),
          confidence: Confidence.review,
        );
      }
    }

    final isActivity = element.name.startsWith('activity');
    final links = isActivity ? filters.where(_isLink).toList() : <XmlElement>[];
    if (!has(_Access.everyone) && !has(_Access.asksUser)) {
      if (has(_Access.unknown)) {
        _add(
          'android.exported.unknown_permission',
          element,
          subject: name,
          detail: access.keys.nonNulls.join(', '),
          confidence: Confidence.review,
        );
      }
      return;
    }
    for (final link in links) {
      _link(link, name);
    }
    _affinity(element, application, name);

    final isLauncher =
        isActivity && filters.any((each) => _has(each, 'MAIN', 'LAUNCHER'));
    if (isLauncher || links.isNotEmpty) {
      _add(
        links.isEmpty
            ? 'android.entry_point.launcher'
            : 'android.entry_point.deep_link',
        element,
        subject: name,
        detail: notes.isEmpty ? null : notes.join(', '),
        confidence: Confidence.review,
      );
      return;
    }
    for (final MapEntry(key: permission, value: each) in access.entries) {
      if (permission == null) continue;
      if (each == _Access.everyone) {
        notes.add('every app gets the permission $permission');
      } else if (each == _Access.asksUser) {
        notes.add('the user can give every app the permission $permission');
      }
    }
    _add(
      'android.exported.${element.name.replaceAll('-', '_')}',
      element,
      subject: name,
      detail: notes.isEmpty ? null : notes.join(', '),
      confidence: exported == null || isOff || !has(_Access.everyone)
          ? Confidence.review
          : Confidence.confirmed,
      severity: isOff || !has(_Access.everyone) ? Severity.low : null,
    );
  }

  void _affinity(XmlElement element, XmlElement application, String name) {
    if (element.name != 'activity' || minSdk == null || minSdk! >= 30) return;
    final affinity =
        element['android:taskAffinity'] ?? application['android:taskAffinity'];
    if (affinity == '') return;
    _add(
      'android.activity.task_affinity',
      element,
      subject: name,
      confidence: Confidence.review,
    );
  }

  // Links.

  bool _has(XmlElement filter, String action, String category) =>
      filter
          .all('action')
          .any(
            (each) => each['android:name'] == 'android.intent.action.$action',
          ) &&
      filter
          .all('category')
          .any(
            (each) =>
                each['android:name'] == 'android.intent.category.$category',
          );

  bool _isLink(XmlElement filter) => _has(filter, 'VIEW', 'BROWSABLE');

  /// Android combines every scheme of a filter with every host in it.
  void _link(XmlElement filter, String name) {
    Set<String> all(String attribute) => {
      for (final data in filter.all('data'))
        if (data[attribute] case final value?) ..._texts(value),
    };

    void add(
      String id,
      String what, {
      Confidence confidence = Confidence.confirmed,
    }) => _add(id, filter, subject: '$name $what', confidence: confidence);

    final schemes = all('android:scheme');
    final hosts = all('android:host');
    final web = schemes.intersection({'http', 'https'});
    for (final scheme in schemes.difference(web)) {
      add(
        'android.deep_link.custom_scheme',
        '$scheme:',
        confidence: Confidence.review,
      );
    }
    if (web.isEmpty) return;
    final shown = hosts.isEmpty ? '*' : (hosts.toList()..sort()).join(',');
    if (web.contains('http')) add('android.deep_link.http', shown);
    if (_boolean(filter, 'android:autoVerify', otherwise: false) != true) {
      add('android.deep_link.unverified', shown);
    }
    if (hosts.isEmpty || hosts.contains('*')) {
      add('android.deep_link.any_host', '*');
    }
    for (final host in hosts) {
      if (host == '*') continue;
      if (host.startsWith('*')) {
        add(
          'android.deep_link.wildcard_host',
          host,
          confidence: Confidence.review,
        );
      }
      if (!(config.expectedHosts?.contains(host.toLowerCase()) ?? true)) {
        add('android.deep_link.unexpected_host', host);
      }
    }
  }

  // Providers.

  void _provider(XmlElement element, String name) {
    const paths = 'android.support.FILE_PROVIDER_PATHS';
    final files = element
        .all('meta-data')
        .where((each) => each['android:name'] == paths)
        .toList();
    if (files.isEmpty) {
      if (_boolean(element, 'android:grantUriPermissions', otherwise: false) !=
              false ||
          element.first('grant-uri-permission') != null) {
        _add(
          'android.provider.grant_uri',
          element,
          subject: name,
          confidence: Confidence.review,
        );
      }
      return;
    }
    for (final each in files) {
      final found = _xml(each, 'android:resource', subject: name);
      for (final (root, file) in found) {
        for (final path in root.children) {
          _sharedPath(path, name, file);
        }
      }
    }
  }

  void _sharedPath(XmlElement path, String provider, String file) {
    final folder = (path['path'] ?? '').trim();
    final isWhole = RegExp(r'^[./]*$').hasMatch(folder);
    final isExternal = path.name.startsWith('external-');
    final id = path.name == 'root-path'
        ? 'android.file_provider.root_path'
        : isExternal
        ? 'android.file_provider.external_path'
        : isWhole
        ? 'android.file_provider.broad_path'
        : null;
    if (id == null) return;
    _add(
      id,
      path,
      subject: '$provider ${path.name}',
      detail: isWhole ? 'the whole folder' : null,
      file: file,
      confidence: path.name == 'root-path'
          ? Confidence.confirmed
          : Confidence.review,
    );
  }
}
