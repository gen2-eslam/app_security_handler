# What your app has to do

This package checks the device and the app while it runs, and protects the screen and the
connection. The rest of security is yours.

## The OWASP Mobile Top 10

This table compares the package with the
[OWASP Mobile Top 10 (2024)](https://owasp.org/www-project-mobile-top-10/):

| Risk | This package | Your app |
|---|---|---|
| M1 Credentials | – | **All of it** |
| M2 Supply chain | Finds a changed signature and an unofficial store | **Check the packages you use** |
| M3 Sign-in and permissions | Finds a missing screen lock and changed biometrics | **Sign-in, and permissions on the server** |
| M4 Input and output | – | **All of it** |
| M5 Communication | Pinning for Dart requests, unsafe Wi-Fi, a proxy and added certificates | **WebViews and native SDKs** |
| M6 Privacy | Hides the screen and copied secrets, and finds or blocks other keyboards | **What you collect, log and share** |
| M7 Binary protection | Root, hooks, debugger, emulator and signature | Build with `--obfuscate`, and let your server decide |
| M8 Configuration | `insecureSettings`, `debugger` and `adb` | **Fix what they find** |
| M9 Data storage | Finds missing secure hardware | **Encrypt what you store** |
| M10 Cryptography | – | **All of it** |

> [!WARNING]
> The device has a part too. The package can tell you that the system is old, that there is
> no screen lock or that the device is rooted, but it cannot fix that. Only the user, or
> the maker of the device, can.

## The OWASP MASVS

Which checks can help you with a control of the
[OWASP MASVS](https://mas.owasp.org/MASVS/). **Using a check does not mean that your app meets the
control**, and nobody has certified this package.

| Control | Weakness (MASWE) | What helps |
|---|---|---|
| RESILIENCE-1 | 0051, 0053, 0052 | `root`, `emulator`, `multiInstance` |
| RESILIENCE-1 | 0054, 0056 | `bootloader`, [server verification](server_verification.md) |
| RESILIENCE-2 | 0055 | [`scanForMalware`](malware_scan.md) |
| RESILIENCE-2 | 0056 | `appIntegrity`, `unofficialStore`, server verification |
| RESILIENCE-3 | 0059 | `obfuscationIssues`, and building with `--obfuscate` |
| RESILIENCE-2 | 0058 | `hooks`, `memoryTampering` |
| RESILIENCE-4 | 0065, 0064, 0063 | `hooks`, `debugger` |
| PLATFORM-3 | 0038, 0039, 0040 | `SensitivePage`, `setOverlayBlocking`, `setScreenControlBlocking`, `untrustedAccessibility` |
| PLATFORM-1 | 0031 | `setThirdPartyKeyboardBlocking`, `untrustedKeyboard` |
| PLATFORM-1, NETWORK-1 | 0018, 0026 | `insecureSettings` |
| NETWORK-1 | 0027 | `trafficInterception` |
| NETWORK-2 | 0028 | [`pinnedHttpClient`](certificate_pinning.md) |
| CODE-1 | 0041 | `outdatedSystem` |
| AUTH, STORAGE | 0017, 0030 | `passcodeNotSet`, `copySensitive` |

Who has to do what is in the [requirements mapping](evaluate/execution/04-owasp-mapping.md), and for links,
web views and other apps in [its second part](evaluate/inter_app_security/04-owasp-mapping.md).

OWASP still changes the numbers of the weaknesses, so look them up before you use them in a report.

## Packages that can help

These are suggestions and not part of this package. We do not test or maintain them, so
check their license, their latest version and their open issues before you use one.

| For | Flutter | Android | iOS |
|---|---|---|---|
| M1, M3: sign-in without keeping a password | [flutter_appauth](https://pub.dev/packages/flutter_appauth), [passkeys](https://pub.dev/packages/passkeys) | [AppAuth](https://github.com/openid/AppAuth-Android), Credential Manager | [AppAuth](https://github.com/openid/AppAuth-iOS), AuthenticationServices |
| M3: ask for a fingerprint or face | [local_auth](https://pub.dev/packages/local_auth) | `BiometricPrompt` | `LocalAuthentication` |
| M2: known holes in your packages | [`dart pub outdated`](https://dart.dev/tools/pub/cmd/pub-outdated), [OSV-Scanner](https://google.github.io/osv-scanner/) | OSV-Scanner | OSV-Scanner |
| M4: check forms | [formz](https://pub.dev/packages/formz) | – | – |
| M4: database queries without injection | [drift](https://pub.dev/packages/drift) | Room | GRDB |
| M5: pin WebViews and native SDKs | – | [Network Security Config](https://developer.android.com/privacy-and-security/security-config) | [`NSPinnedDomains`](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains) |
| M6: ask for permissions | [permission_handler](https://pub.dev/packages/permission_handler), [app_tracking_transparency](https://pub.dev/packages/app_tracking_transparency) | Activity Result API | [Privacy manifest](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files) |
| M9: tokens and other small secrets | [flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage) | [Android Keystore](https://developer.android.com/privacy-and-security/keystore) | [Keychain](https://developer.apple.com/documentation/security/keychain-services), [Valet](https://github.com/square/Valet) |
| M9: an encrypted database | [sqlite3](https://pub.dev/packages/sqlite3) with `source: sqlite3mc` | [SQLCipher](https://github.com/sqlcipher/sqlcipher-android) | SQLCipher |
| M10: encryption | [cryptography](https://pub.dev/packages/cryptography) | [Tink](https://developers.google.com/tink) | [CryptoKit](https://developer.apple.com/documentation/cryptokit) |

Two that older guides still name are no longer a good choice: Android's
`EncryptedSharedPreferences` is deprecated, and `sqlcipher_flutter_libs` has ended in favor
of `sqlite3` 3.x.

## Rules that no package can follow for you

- Never put an API secret or a private key in the app. Anyone can take it out, also with
  `--obfuscate`.
- Check every permission and every input again on the server. A changed app can send
  anything.
- Have a way to make users update, such as a minimum version that your server tells the app, so that you
  can close a hole in an old version. This package has none.
- Do not keep the user's password. Keep a token that expires and that the server can revoke.
- Do not write tokens or personal data to logs, analytics or crash reports.
- Collect only what you need, tell the user why, and let them delete it.
- Do not invent your own encryption, and never put its key in the code.

For a full list, use the [OWASP MASVS](https://mas.owasp.org/MASVS/).
