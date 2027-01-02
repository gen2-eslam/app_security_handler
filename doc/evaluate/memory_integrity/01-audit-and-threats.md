# Audit, threats and research

State before: release 1.11.0. For people who work on the package. To use the check, read
[Memory integrity](../../memory_integrity.md).

## What existed

| Topic | Android before | iOS before | Gap | Priority | Now |
|---|---|---|---|---|---|
| Code compared with its file | `code:` in `hooks`, for all libraries | The kernel's own mark for pages that were written to. The file is not compared | Own result, and what was not compared | P1 | Shared, and reported as `unchecked` |
| Memory that can be written to | No | No | Code left writable says that someone changed it or will | P1 | `writableCode:`, `writableTable:` |
| Hidden libraries | Only without a file | `hidden:` in `hooks` | Android: libraries that are mapped without the linker | P1 | `hidden:` |
| Function tables | All libraries, if they lead to code without a file | Own libraries | Functions that the package needs itself | P0 | `import:` |
| Java methods to this package's native code | No | Not applicable | Another library can register its own functions | P0 | `method:app_security_handler` |
| One API and callback | `onHookDetected` only | The same | Types, and what is missing | P1 | `checkMemoryIntegrity`, `onMemoryTamperingDetected` |
| Risk | `hooks` | The same | One change would count twice | P1 | Counted once |
| Protected values in Dart | No | No | See [the decision](02-design-and-safety.md#protectedvalue-was-not-built) | P2 | Deferred |

P0 is a trust problem of the check itself, P1 an important gap, P2 an improvement.

## Who can do what

| Someone who | Can | The check |
|---|---|---|
| Adds a known tool to the app | Change functions and tables | Usually sees it |
| Adds an own library to a repacked app | The same, before the check runs | Sees changes of system code. `appIntegrity` has to see the repacking |
| Controls the system, by root or a jailbreak | Hide mappings, answer for the kernel | Can miss everything |
| Only reads the memory | Take secrets | Sees nothing |
| Changes the app's data | Change a balance on the screen | Sees nothing. The server has to decide |
| Patches this check | Return any answer | `import:` and `method:` see only simple forms |

The check makes changes harder and visible on devices that are not fully controlled. It proves nothing to a
server.

## Techniques

| Technique | Platform | Adopted? | False alarms | Evidence |
|---|---|---|---|---|
| Compare code with its file, or on iOS ask the kernel which pages were written to | Both | Existed | SDKs that change functions | Unit tests with real memory |
| Writable code and tables | Both | Yes. Tables are weak | Protection SDKs, old libraries with small pages | Device program on Android 17, XCTest |
| Libraries that the linker does not know | Android | Yes, looked at twice, off with a native bridge | Translated processors, updates of Google Play services | Device program, host test |
| Own imports lead to the system | Both | Yes | A library in the app that replaces a system function | Device program, XCTest |
| A hash of the code from build time | Both | No. Google Play and Apple sign and change the file after the build, and the hash would be in the app that it protects | – | – |
| A snapshot after the start as proof | Both | No. It trusts a process that can already be changed | – | – |
| Follow every pointer in memory | Both | No. Slow, and honest pointers lead everywhere | – | – |
| Tagged memory (MTE), HWASan | Android | No. They find bugs, not tampering, and belong in a test build | – | – |

## Sources

Read on 2 January 2027. Nothing was copied from them.

| Source | Used for |
|---|---|
| OWASP MASTG: MASTG-KNOW-0032, 0118 and 0140, MASTG-BEST-0041 and 0067 (CC BY-SA 4.0) | What runtime integrity checks look at, and that they can be bypassed |
| OWASP MASWE-0058 | The weakness that these checks belong to |
| Android documentation: HWAddressSanitizer, and pages of 16 KB in compatibility mode | Test builds, and why libraries with small pages have writable tables |

Apple's pages on code signing and on the loader were not read for this work. That part follows the headers
of the SDK. `_dyld_shared_cache_contains_path` is public, in `mach-o/dyld.h`. No private function is used.
