# Documentation

| Read | To |
|---|---|
| [Getting started](getting_started.md) | Install the package, describe your app and add the first protections |
| [Start with callbacks](callbacks.md) | Start everything with one call, and find the callback of each threat |
| [Checks](checks.md) | See all 30 checks, choose what runs and read the results |
| [Memory integrity](memory_integrity.md) | Find changes to the app's own code while it runs |
| [Screen protection](screen_protection.md) | Stop screenshots, recordings, overlays and other keyboards |
| [Certificate pinning](certificate_pinning.md) | Refuse a server that is not yours |
| [Malware scan](malware_scan.md) | Look for dangerous apps on Android |
| [Reports and server decisions](server.md) | Send results to your server |
| [Server verification](server_verification.md) | Use Play Integrity and App Attest |
| [Deep links](deep_link_security.md) | Decide which links may open a screen |
| [Web views](webview_security.md) | Decide which pages may open, and what they may ask the app |
| [Other Android apps](android_ipc_security.md) | Check intents, callers and broadcasts in your own Kotlin code |
| [Other iOS apps](ios_platform_security.md) | Use URL schemes, shared data and `WKWebView` safely in your own Swift code |
| [Security testing lab](security_testing_lab.md) | Run the checks of links and other apps on a real Android |
| [Application security audit](application_security_audit.md) | Find unsafe settings of your app with one command, before a release |
| [App access risk](app_access_risk.md) | Hear about remote control and screen capture apps, on Android |
| [API reference](api_reference.md) | Look up a class or method |
| [Troubleshooting](troubleshooting.md) | Solve a problem |
| [Limits](limits.md) | Know what the package cannot do |
| [What your app has to do](app_security_guide.md) | Cover the rest of the OWASP Mobile Top 10 |
| [How it works](how_it_works.md) | See the method behind each check, and add one |
| [Test plan for real devices](device_testing.md) | Test the checks on honest and rooted devices |
| [Security evaluation](evaluate/README.md) | See what could be better, if you work on the package |

For a whole app, see [secure_app.dart](../example/lib/secure_app.dart).
