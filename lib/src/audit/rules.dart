import 'finding.dart';

/// What is the same for every finding with one id.
class AuditRule {
  const AuditRule(
    this.severity,
    this.category,
    this.title,
    this.fix,
    this.reference,
  );

  final Severity severity;
  final String category;
  final String title;
  final String fix;
  final String reference;
}

/// The platform is the first word of the id: `android`, `ios` or `source`.
String platformOf(String id) => id.split('.').first;

const _risks = 'https://developer.android.com/privacy-and-security/risks';
const _guide = 'https://developer.android.com';
const _apple = 'https://developer.apple.com/documentation';
const _plist = '$_apple/bundleresources/information-property-list';
const _entitlements = '$_apple/bundleresources/entitlements';

const _closeComponent =
    'Set android:exported="false", or ask for a permission of the level signature. '
    'If other apps need it, check every value that comes in.';

/// Every finding that the audit knows. The ids are stable: an app keeps them in its
/// `security_audit.json`.
const auditRules = <String, AuditRule>{
  // Android: components.
  'android.exported.activity': AuditRule(
    Severity.medium,
    'ipc',
    'Every app can open this activity',
    _closeComponent,
    '$_risks/android-exported',
  ),
  'android.exported.activity_alias': AuditRule(
    Severity.medium,
    'ipc',
    'Every app can open this activity alias',
    '$_closeComponent An alias does not get the permission of its activity.',
    '$_guide/guide/topics/manifest/activity-alias-element',
  ),
  'android.exported.receiver': AuditRule(
    Severity.medium,
    'ipc',
    'Every app can send to this receiver',
    _closeComponent,
    '$_risks/insecure-broadcast-receiver',
  ),
  'android.exported.service': AuditRule(
    Severity.high,
    'ipc',
    'Every app can use this service',
    _closeComponent,
    '$_risks/android-exported',
  ),
  'android.exported.provider': AuditRule(
    Severity.high,
    'ipc',
    'Every app can use this content provider',
    _closeComponent,
    '$_risks/android-exported',
  ),
  'android.exported.unknown_permission': AuditRule(
    Severity.low,
    'ipc',
    'The permission of an exported component is not declared in this app',
    'Find out who declares it and with which level. If nobody does, another app can '
        'declare it and get in.',
    '$_risks/custom-permissions',
  ),
  'android.entry_point.launcher': AuditRule(
    Severity.info,
    'ipc',
    'The launcher opens this activity, and so can every app',
    'This is normal. Do not trust the extras of its intent.',
    '$_risks/access-control-to-exported-components',
  ),
  'android.entry_point.deep_link': AuditRule(
    Severity.low,
    'ipc',
    'Web pages and other apps can open this activity with a link',
    'This is normal for links. Check the host, path and values of each link, and let no '
        'link do something without asking the user.',
    '$_risks/unsafe-use-of-deeplinks',
  ),
  'android.provider.path_permission': AuditRule(
    Severity.medium,
    'ipc',
    'A path of a provider has a weaker permission',
    'Use a permission of the level signature for the path, or remove path-permission.',
    '$_guide/guide/topics/manifest/path-permission-element',
  ),
  'android.provider.grant_uri': AuditRule(
    Severity.info,
    'ipc',
    'A provider can let other apps in for one URI',
    'Grant only the URI that the other app needs, and only for reading.',
    '$_guide/guide/topics/manifest/provider-element',
  ),
  'android.activity.task_affinity': AuditRule(
    Severity.low,
    'ipc',
    'On Android 10 and older, another app can put its screen in the task of this one',
    'Set android:taskAffinity="" on the activity, or minSdk to 30.',
    '$_risks/strandhogg',
  ),

  // Android: permissions.
  'android.permission.weak_definition': AuditRule(
    Severity.low,
    'permissions',
    'This app declares a permission that other apps can get',
    'Use android:protectionLevel="signature" if only your own apps need it.',
    '$_risks/custom-permissions',
  ),
  'android.permission.sensitive': AuditRule(
    Severity.info,
    'permissions',
    'The app asks for a sensitive permission',
    'Remove it if you do not need it: a package can add it. List the ones you need in '
        'expectedPermissions.',
    '$_guide/training/permissions/evaluating',
  ),
  'android.permission.unexpected': AuditRule(
    Severity.medium,
    'permissions',
    'The app asks for a permission that is not in expectedPermissions',
    'Remove it with tools:node="remove", or add it to expectedPermissions.',
    '$_guide/build/manage-manifests',
  ),

  // Android: the app as a whole.
  'android.debuggable': AuditRule(
    Severity.high,
    'build',
    'The app is debuggable',
    'Build a release, and do not set android:debuggable yourself.',
    '$_risks/android-debuggable',
  ),
  'android.test_only': AuditRule(
    Severity.medium,
    'build',
    'The app is only for tests',
    'Remove android:testOnly.',
    '$_guide/guide/topics/manifest/application-element',
  ),
  'android.backup.unrestricted': AuditRule(
    Severity.medium,
    'storage',
    'All data of the app can be in a backup',
    'Set android:allowBackup="false", or exclude your secrets with dataExtractionRules '
        'and, for Android 11 and older, fullBackupContent.',
    '$_guide/identity/data/autobackup',
  ),
  'android.backup.partial_rules': AuditRule(
    Severity.medium,
    'storage',
    'The backup has rules for some cases, and all data in the others',
    'Give rules for cloud-backup and device-transfer in dataExtractionRules, and '
        'fullBackupContent for Android 11 and older.',
    '$_guide/identity/data/autobackup',
  ),
  'android.backup.rules': AuditRule(
    Severity.info,
    'storage',
    'The backup has rules',
    'Check that they exclude every file with a secret.',
    '$_guide/identity/data/autobackup',
  ),
  'android.backup.device_transfer': AuditRule(
    Severity.low,
    'storage',
    'A new phone can still get the data of the app',
    'On Android 12 and newer, allowBackup="false" can leave the transfer between phones '
        'on. Exclude your secrets for device-transfer in dataExtractionRules.',
    '$_guide/identity/data/autobackup',
  ),
  'android.resource.unresolved': AuditRule(
    Severity.low,
    'build',
    'A file or value that the manifest names was not found',
    'It may be in a library. Look at it yourself, or check the APK with --apk.',
    '$_guide/build/manage-manifests',
  ),

  // Android: network.
  'android.cleartext.enabled': AuditRule(
    Severity.high,
    'network',
    'Plain http is allowed everywhere',
    'Remove usesCleartextTraffic and cleartextTrafficPermitted="true".',
    '$_risks/cleartext-communications',
  ),
  'android.cleartext.domain': AuditRule(
    Severity.medium,
    'network',
    'Plain http is allowed for a domain',
    'Use https for it, or keep the exception in debug builds only.',
    '$_risks/cleartext-communications',
  ),
  'android.network.user_ca': AuditRule(
    Severity.high,
    'network',
    'The app trusts authorities that the user added',
    'Move <certificates src="user"> to debug-overrides.',
    '$_guide/privacy-and-security/security-config',
  ),

  // Android: files and links.
  'android.file_provider.root_path': AuditRule(
    Severity.high,
    'storage',
    'A FileProvider can share every file that the app can read',
    'Replace root-path with a folder that has only files to share.',
    '$_risks/file-providers',
  ),
  'android.file_provider.broad_path': AuditRule(
    Severity.medium,
    'storage',
    'A FileProvider can share a whole folder of the app',
    'Name a folder that has only files to share.',
    '$_risks/file-providers',
  ),
  'android.file_provider.external_path': AuditRule(
    Severity.low,
    'storage',
    'A FileProvider shares files of the shared storage',
    'Other apps may read or change them. Use cache-path for files you create.',
    '$_risks/file-providers',
  ),
  'android.deep_link.custom_scheme': AuditRule(
    Severity.low,
    'links',
    'Another app can take links with this scheme',
    'Use App Links with https for logins and everything secret.',
    '$_risks/unsafe-use-of-deeplinks',
  ),
  'android.deep_link.http': AuditRule(
    Severity.low,
    'links',
    'The app opens links with plain http',
    'Accept only https.',
    '$_risks/unsafe-use-of-deeplinks',
  ),
  'android.deep_link.unverified': AuditRule(
    Severity.medium,
    'links',
    'Android does not verify that these web links are yours',
    'Add android:autoVerify="true" and put assetlinks.json on the host.',
    '$_guide/training/app-links/verify-applinks',
  ),
  'android.deep_link.any_host': AuditRule(
    Severity.medium,
    'links',
    'The app opens web links of every host',
    'Name the host in android:host.',
    '$_risks/unsafe-use-of-deeplinks',
  ),
  'android.deep_link.wildcard_host': AuditRule(
    Severity.low,
    'links',
    'The app opens links of every host below a domain',
    'Name the hosts, unless you control every one of them.',
    '$_risks/unsafe-use-of-deeplinks',
  ),
  'android.deep_link.unexpected_host': AuditRule(
    Severity.medium,
    'links',
    'The app opens links of a host that is not in expectedHosts',
    'Remove the host, or add it to expectedHosts.',
    '$_risks/unsafe-use-of-deeplinks',
  ),

  // iOS: Info.plist.
  'ios.ats.arbitrary_loads': AuditRule(
    Severity.high,
    'network',
    'Plain http is allowed everywhere',
    'Remove NSAllowsArbitraryLoads.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.ats.web_content': AuditRule(
    Severity.medium,
    'network',
    'Plain http is allowed in web views',
    'Remove NSAllowsArbitraryLoadsInWebContent.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.ats.media': AuditRule(
    Severity.medium,
    'network',
    'Plain http is allowed for media',
    'Remove NSAllowsArbitraryLoadsForMedia.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.ats.local_network': AuditRule(
    Severity.info,
    'network',
    'Plain http is allowed in the local network',
    'Remove NSAllowsLocalNetworking if the app talks to no device at home.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.ats.domain_http': AuditRule(
    Severity.medium,
    'network',
    'Plain http is allowed for a domain',
    'Remove NSExceptionAllowsInsecureHTTPLoads.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.ats.weak_tls': AuditRule(
    Severity.medium,
    'network',
    'TLS 1.0 or 1.1 is allowed for a domain',
    'Remove NSExceptionMinimumTLSVersion.',
    '$_plist/nsapptransportsecurity',
  ),
  'ios.url_scheme': AuditRule(
    Severity.low,
    'links',
    'Another app can take links with this scheme',
    'Use Universal Links for logins and everything secret.',
    '$_apple/xcode/defining-a-custom-url-scheme-for-your-app',
  ),
  'ios.file_sharing': AuditRule(
    Severity.medium,
    'storage',
    'A computer can read the Documents folder',
    'Remove UIFileSharingEnabled, or keep no secret in Documents.',
    '$_plist/uifilesharingenabled',
  ),
  'ios.documents_in_place': AuditRule(
    Severity.low,
    'storage',
    'The app opens documents where they are, and other apps can change them',
    'Remove LSSupportsOpeningDocumentsInPlace if you do not need it. Together with '
        'UIFileSharingEnabled it shows Documents in the Files app.',
    '$_plist/lssupportsopeningdocumentsinplace',
  ),
  'ios.usage_description': AuditRule(
    Severity.info,
    'permissions',
    'The app can ask for sensitive access',
    'Remove it if you do not need it. List the ones you need in expectedPermissions.',
    '$_apple/uikit/requesting-access-to-protected-resources',
  ),
  'ios.usage_description.empty': AuditRule(
    Severity.low,
    'permissions',
    'The app does not say why it asks for access',
    'Write the reason for the user.',
    '$_apple/uikit/requesting-access-to-protected-resources',
  ),
  'ios.permission.unexpected': AuditRule(
    Severity.medium,
    'permissions',
    'The app can ask for access that is not in expectedPermissions',
    'Remove the usage description, or add it to expectedPermissions.',
    '$_apple/uikit/requesting-access-to-protected-resources',
  ),
  'ios.extension': AuditRule(
    Severity.info,
    'ipc',
    'The app has an extension, which other apps or iOS can start',
    'Check what it accepts. The checks of this package do not run in an extension.',
    '$_plist/nsextension',
  ),

  // iOS: entitlements.
  'ios.associated_domain.developer_mode': AuditRule(
    Severity.medium,
    'links',
    'An associated domain is in developer mode',
    'Remove ?mode=developer from the release.',
    '$_entitlements/com.apple.developer.associated-domains',
  ),
  'ios.associated_domain.wildcard': AuditRule(
    Severity.low,
    'links',
    'Every host below a domain belongs to the app',
    'Name the hosts, unless you control every one of them.',
    '$_entitlements/com.apple.developer.associated-domains',
  ),
  'ios.associated_domain.unexpected': AuditRule(
    Severity.medium,
    'links',
    'An associated domain is not in expectedHosts',
    'Remove the domain, or add it to expectedHosts.',
    '$_entitlements/com.apple.developer.associated-domains',
  ),
  'ios.app_group': AuditRule(
    Severity.info,
    'storage',
    'The app shares files with other apps of your team',
    'Keep no secret in the group that the others do not need.',
    '$_entitlements/com.apple.security.application-groups',
  ),
  'ios.keychain_group': AuditRule(
    Severity.info,
    'storage',
    'The app shares Keychain items with other apps of your team',
    'Keep no secret in the group that the others do not need.',
    '$_entitlements/keychain-access-groups',
  ),
  'ios.get_task_allow': AuditRule(
    Severity.high,
    'build',
    'A debugger may attach to the app',
    'Remove get-task-allow. Xcode adds it to debug builds itself.',
    '$_apple/security/resolving-common-notarization-issues',
  ),

  // The source code, all heuristic.
  'source.tls.accept_all': AuditRule(
    Severity.high,
    'network',
    'The app may accept every certificate',
    'Remove the callback, or use AppSecurityHandler.pinnedHttpClient.',
    'https://api.dart.dev/dart-io/HttpClient/badCertificateCallback.html',
  ),
  'source.http_url': AuditRule(
    Severity.medium,
    'network',
    'An address starts with http://',
    'Use https.',
    'https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/',
  ),
  'source.android.mutable_pending_intent': AuditRule(
    Severity.medium,
    'ipc',
    'Another app may change a PendingIntent',
    'Use FLAG_IMMUTABLE. If it must be mutable, name the class of its intent.',
    '$_risks/pending-intent',
  ),
  'source.android.pending_intent_flag': AuditRule(
    Severity.low,
    'ipc',
    'A PendingIntent does not say if it can be changed',
    'Add FLAG_IMMUTABLE.',
    '$_risks/pending-intent',
  ),
  'source.android.receiver_flag': AuditRule(
    Severity.medium,
    'ipc',
    'A receiver does not say if other apps can send to it',
    'Use ContextCompat.registerReceiver with RECEIVER_NOT_EXPORTED.',
    '$_risks/insecure-broadcast-receiver',
  ),
  'source.android.world_readable': AuditRule(
    Severity.high,
    'storage',
    'A file may be open to every app',
    'Use MODE_PRIVATE, and share a file with a FileProvider.',
    '$_guide/reference/android/content/Context',
  ),
  'source.webview.file_access': AuditRule(
    Severity.medium,
    'webview',
    'A web view may read files of the app',
    'Turn file access off, and use WebViewAssetLoader.',
    '$_risks/webview-unsafe-file-inclusion',
  ),
  'source.webview.ssl_error': AuditRule(
    Severity.high,
    'webview',
    'A web view may accept every certificate',
    'Cancel the request when there is a certificate error.',
    '$_guide/reference/android/webkit/WebViewClient',
  ),
  'source.webview.js_bridge': AuditRule(
    Severity.medium,
    'webview',
    'JavaScript of a web page may call the app',
    'Open only your own https pages in it, and check every message.',
    '$_risks/insecure-webview-native-bridges',
  ),
  'source.log.secret': AuditRule(
    Severity.medium,
    'storage',
    'A secret may be in the log',
    'Do not log it, also not in debug builds.',
    '$_risks/log-info-disclosure',
  ),
  'source.build.testing_mode': AuditRule(
    Severity.medium,
    'build',
    'A build script sets SECURITY_MODE to testing',
    'Use it only for testers. Check your release with tool/check_release.dart.',
    'https://github.com/gen2-eslam/app_security_handler/blob/main/doc/getting_started.md',
  ),
  'source.package.not_started': AuditRule(
    Severity.low,
    'build',
    'The app may never start the checks of this package',
    'Call AppSecurityHandler.instance.initialize when the app starts.',
    'https://github.com/gen2-eslam/app_security_handler/blob/main/doc/getting_started.md',
  ),
};
