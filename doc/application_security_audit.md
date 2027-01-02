# Application security audit

`dart run app_security_handler:audit` reads the settings of your app on your computer and
lists what makes it easier to attack. It is a tool for developers: it is not part of your
app, changes nothing and sends nothing.

## Start

1. Build a release, so that the audit sees what your packages add:
   `flutter build apk --release`
2. Run the audit in the folder of your app: `dart run app_security_handler:audit`
3. Fix each finding, or accept it with a reason in [`security_audit.json`](#accept-a-finding).

Use the `dart` that comes with Flutter.

This is the real answer for the [example app](../example) of this package:

```text
Read:
  build/app/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml
  ios/Runner/Info.plist
  9 source files

Notes:
  The Android build is older than the manifest or the packages of the app. Build it again if you changed them.

[medium, confirmed] android.backup.unrestricted
  All data of the app can be in a backup: application
  build/app/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml:80
  allowBackup is not set, and is on without a value
  Fix: Set android:allowBackup="false", or exclude your secrets with dataExtractionRules and, for Android 11 and older, fullBackupContent.
  https://developer.android.com/identity/data/autobackup

[info, review] android.entry_point.launcher
  The launcher opens this activity, and so can every app: com.appsecurity.app_security_handler_example.MainActivity
  build/app/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml:86
  Fix: This is normal. Do not trust the extras of its intent.
  https://developer.android.com/privacy-and-security/risks/access-control-to-exported-components

1 confirmed, 1 to review, 0 heuristic, 0 accepted. Failed: 1 at medium or above.
```

A new Flutter app has the same first finding.

## Options

| Option | Use |
|---|---|
| `--platform android`, `ios` or `all` | Check only one. `all` checks the folders that are there |
| `--manifest <file>` | Name the final manifest, for example if you have flavors |
| `--apk <file>` | Read an APK instead. Needs `aapt2` in `ANDROID_HOME` |
| `--config <file>` | Another file than `security_audit.json` |
| `--fail-on info`, `low`, `medium` or `high` | The lowest severity that fails. `medium` without it |
| `--fail-on-heuristics` | Also fail because of a search in the source code |
| `--json`, `--output <file>` | Write JSON, or write to a file |

| Exit code | Meaning |
|---|---|
| 0 | Everything was read, and nothing fails |
| 1 | There are confirmed findings at or above the severity. The audit can be incomplete too |
| 2 | Wrong options or config, or something could not be read. This is not a clean result |

## How sure a finding is

| Confidence | Meaning | Fails a build |
|---|---|---|
| `confirmed` | The file proves the setting. It does not prove that someone can use it | Yes |
| `review` | The setting can be right, and a person has to decide | Never |
| `heuristic` | A search in the source code, which can be wrong | Only with `--fail-on-heuristics` |

## Accept a finding

Put a `security_audit.json` in the folder of your app. Every key is optional. An unknown
key, an unknown id or a missing reason is an error.

```json
{
  "failOn": "medium",
  "failOnHeuristics": false,
  "accepted": [
    {
      "id": "android.backup.unrestricted",
      "subject": "application",
      "reason": "The app stores nothing but the theme"
    }
  ],
  "expectedExported": ["com.example.shop.MainActivity"],
  "expectedPermissions": {
    "android": ["android.permission.INTERNET"],
    "ios": ["NSCameraUsageDescription"]
  },
  "expectedHosts": ["shop.example.com"]
}
```

- `subject` is the text after the title in the report, without the line number. It must
  match exactly.
- `expectedExported` accepts a component by its name. It does not notice if the component
  loses its permission later.
- With `expectedPermissions`, each other permission is a finding. This shows what an update of
  a package adds. Without a list for a platform, sensitive permissions are only shown.
- With `expectedHosts`, each other host of a link filter or associated domain is a finding.
- The report lists what the config accepts but the app no longer has. Remove it.

## In CI

Add this after the step that builds your release:

```yaml
- run: flutter build apk --release
- run: dart run app_security_handler:audit --json --output security_audit_report.json
```

The step fails with exit code 1 or 2. The report has names of your components and hosts,
but no values of your source code. Decide who may read it before you upload it.

## Findings

The severity here is the usual one. A component that is disabled, or that the user has to
allow, has a lower one.

### Android

| Id | Severity | Meaning |
|---|---|---|
| `android.exported.activity` | medium | Every app can open this activity |
| `android.exported.activity_alias` | medium | Every app can open this activity alias |
| `android.exported.receiver` | medium | Every app can send to this receiver |
| `android.exported.service` | high | Every app can use this service |
| `android.exported.provider` | high | Every app can use this content provider |
| `android.exported.unknown_permission` | low | The permission of an exported component is not declared in this app |
| `android.entry_point.launcher` | info | The launcher opens this activity, and so can every app |
| `android.entry_point.deep_link` | low | Web pages and other apps can open this activity with a link |
| `android.provider.path_permission` | medium | A path of a provider has a weaker permission |
| `android.provider.grant_uri` | info | A provider can let other apps in for one URI |
| `android.activity.task_affinity` | low | On Android 10 and older, another app can put its screen in the task of this one |
| `android.permission.weak_definition` | low | This app declares a permission that other apps can get |
| `android.permission.sensitive` | info | The app asks for a sensitive permission |
| `android.permission.unexpected` | medium | The app asks for a permission that is not in expectedPermissions |
| `android.debuggable` | high | The app is debuggable |
| `android.test_only` | medium | The app is only for tests |
| `android.backup.unrestricted` | medium | All data of the app can be in a backup |
| `android.backup.partial_rules` | medium | The backup has rules for some cases, and all data in the others |
| `android.backup.rules` | info | The backup has rules |
| `android.backup.device_transfer` | low | A new phone can still get the data of the app |
| `android.resource.unresolved` | low | A file or value that the manifest names was not found |
| `android.cleartext.enabled` | high | Plain http is allowed everywhere |
| `android.cleartext.domain` | medium | Plain http is allowed for a domain |
| `android.network.user_ca` | high | The app trusts authorities that the user added |
| `android.file_provider.root_path` | high | A FileProvider can share every file that the app can read |
| `android.file_provider.broad_path` | medium | A FileProvider can share a whole folder of the app |
| `android.file_provider.external_path` | low | A FileProvider shares files of the shared storage |
| `android.deep_link.custom_scheme` | low | Another app can take links with this scheme |
| `android.deep_link.http` | low | The app opens links with plain http |
| `android.deep_link.unverified` | medium | Android does not verify that these web links are yours |
| `android.deep_link.any_host` | medium | The app opens web links of every host |
| `android.deep_link.wildcard_host` | low | The app opens links of every host below a domain |
| `android.deep_link.unexpected_host` | medium | The app opens links of a host that is not in expectedHosts |

### iOS

| Id | Severity | Meaning |
|---|---|---|
| `ios.ats.arbitrary_loads` | high | Plain http is allowed everywhere |
| `ios.ats.web_content` | medium | Plain http is allowed in web views |
| `ios.ats.media` | medium | Plain http is allowed for media |
| `ios.ats.local_network` | info | Plain http is allowed in the local network |
| `ios.ats.domain_http` | medium | Plain http is allowed for a domain |
| `ios.ats.weak_tls` | medium | TLS 1.0 or 1.1 is allowed for a domain |
| `ios.url_scheme` | low | Another app can take links with this scheme |
| `ios.file_sharing` | medium | A computer can read the Documents folder |
| `ios.documents_in_place` | low | The app opens documents where they are, and other apps can change them |
| `ios.usage_description` | info | The app can ask for sensitive access |
| `ios.usage_description.empty` | low | The app does not say why it asks for access |
| `ios.permission.unexpected` | medium | The app can ask for access that is not in expectedPermissions |
| `ios.extension` | info | The app has an extension, which other apps or iOS can start |
| `ios.associated_domain.developer_mode` | medium | An associated domain is in developer mode |
| `ios.associated_domain.wildcard` | low | Every host below a domain belongs to the app |
| `ios.associated_domain.unexpected` | medium | An associated domain is not in expectedHosts |
| `ios.app_group` | info | The app shares files with other apps of your team |
| `ios.keychain_group` | info | The app shares Keychain items with other apps of your team |
| `ios.get_task_allow` | high | A debugger may attach to the app |

### Source code

All of them are `heuristic`.

| Id | Severity | Meaning |
|---|---|---|
| `source.tls.accept_all` | high | The app may accept every certificate |
| `source.http_url` | medium | An address starts with http:// |
| `source.android.mutable_pending_intent` | medium | Another app may change a PendingIntent |
| `source.android.pending_intent_flag` | low | A PendingIntent does not say if it can be changed |
| `source.android.receiver_flag` | medium | A receiver does not say if other apps can send to it |
| `source.android.world_readable` | high | A file may be open to every app |
| `source.webview.file_access` | medium | A web view may read files of the app |
| `source.webview.ssl_error` | high | A web view may accept every certificate |
| `source.webview.js_bridge` | medium | JavaScript of a web page may call the app |
| `source.log.secret` | medium | A secret may be in the log |
| `source.build.testing_mode` | medium | A build script sets SECURITY_MODE to testing |
| `source.package.not_started` | low | The app may never start the checks of this package |

## Limits

- **Settings do not prove a hole, and a clean result does not prove safety.** The audit sees
  that an activity is exported, and not what it does with an intent. It does not replace a
  review or a penetration test.
- **The manifest in the source is not enough.** Without a release build, the audit reads
  `android/app/src/main/AndroidManifest.xml`, says `NOT COMPLETE` and never exits with 0: what
  packages, flavors and Gradle add is missing.
- **The build can be old.** A note tells you if the manifest or `pubspec.lock` is newer. It does
  not notice a change in a Gradle file. It does not change the exit code, so build right before the audit.
- **Only one release build at a time.** With flavors, run it once for each with `--manifest`.
- **Files in libraries from Maven are not found** by the manifest alone. They become
  `android.resource.unresolved`. `--apk` finds them. Without the network settings or a value such as
  `debuggable`, the audit says `NOT COMPLETE` and exits with 2.
- **Permissions of other apps are not known.** Neither are a few of Android. They become
  `android.exported.unknown_permission`, and never count as safe.
- **Receivers that the code registers are not in a manifest.** Only the search in the source
  code can find them.
- **iOS is read from the source.** What an Xcode build setting changes in the finished app is
  missing. If a value that matters comes from one, the audit exits with 2. A binary plist is refused. If an entitlements file is for debug is guessed from
  its name.
- **The search in the source code compares text.** It reads your `lib`, `android/app/src`, `ios` and
  build scripts, and not your packages. It misses what is written in another way, and finds
  harmless code.

## The other two tools

| Tool | Looks at | Use it |
|---|---|---|
| This audit | The settings and source code of the app | While you develop, and in CI |
| [`tool/check_release.dart`](../tool/check_release.dart) | One APK: certificate, package name, native libraries, `SECURITY_MODE` of the build | Before you give an APK to users |
| [`SecurityThreat.insecureSettings`](checks.md#insecuresettings) | The app that runs, with a few of these settings | In a test on a device |

They do not replace each other. The audit does not check who signed the app, and a setting that
is accepted here is not accepted in `SecurityConfig.acceptedSettings`.
