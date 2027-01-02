# Memory integrity

Finds changes to your app's own code while it runs. It looks at the code of the loaded libraries, at the
tables that lead from one function to another, and at the protection of that memory.

It reads only this app's memory. It changes nothing, and never returns an address or what the memory has.

## Use it

Ask once, for example before a payment:

```dart
final report = await AppSecurityHandler.instance.checkMemoryIntegrity();

if (report.state == ThreatState.detected) {
  refusePayment();
} else if (!report.isComplete) {
  // Not safe, and no proof of an attack.
  askTheServer(report.unchecked);
}
```

Or get a call when something is found:

```dart
await AppSecurityHandler.instance.initialize(
  config: SecurityConfig(
    threats: {...SecurityThreat.standard, SecurityThreat.memoryTampering},
  ),
  callbacks: SecurityCallbacks(
    onMemoryTamperingDetected: (update) {
      final report = MemoryIntegrityReport.of(update.status);
      log(report.findings);
    },
  ),
);
```

Without `threats`, setting the callback is enough to turn the check on. It is not in
`SecurityThreat.standard`, because `hooks` is and finds most of the same changes.

## `hooks` or `memoryTampering`?

| | `hooks` | `memoryTampering` |
|---|---|---|
| Code that differs from its file, changed tables and methods | Yes | Yes |
| Names of known tools, their threads, files and port | Yes | |
| Code or tables that can be written to | | Yes |
| Android: libraries that hide from the linker | | Yes |
| The functions that this package itself needs | Android: one table | Yes |
| Says what it could not see although it found something | | Yes |

If both are on, they share one scan. `RiskPolicy` counts a change that both found as one piece of evidence.

## What a finding means

| `MemoryFindingKind` | In `details` | Confidence |
|---|---|---|
| `changedCode` | `code:<library>` | Moderate |
| `writableCode` | `writableCode:<library>` | Moderate |
| `changedTable` | `table:<name>` | Moderate |
| `changedMethod` | `method:<class>.<name>` | Moderate |
| `changedImport` | `import:<name>` | Moderate |
| `hiddenLibrary` | `hidden:<library>` | Moderate |
| `generatedCode` | `code:generated` | Weak |
| `writableTable` | `writableTable:<library>` | Weak |
| `libraryInMemory` | `library:memory` | Weak |

- Weak findings alone are never `detected`. They are in the report, so that you can look at them.
- No finding is *strong*. An SDK in your app that changes functions, such as some crash reporters and
  protection SDKs, looks the same as an attack.
- `notDetected` with `isComplete` means that the important parts were checked and nothing was seen. Android
  does not list other libraries that it could not compare. It does not mean that nothing was changed.

## What it cannot do

- **It does not see reading.** Someone who only reads the app's memory leaves no trace in it.
- **It does not protect your variables.** Changed data, such as a balance, is not noticed. Keep what
  matters on your server.
- **It does not see Dart.** Dart code is compared as part of `libapp.so` or `App`, but not the objects of
  your app.
- **Someone who controls the device can hide from it**, for example from the kernel, or by changing this
  check. Use [server verification](server_verification.md) for anything that matters.
- **It does not check the installed file.** Android compares the code with the file on the device, and iOS
  asks the kernel which pages were written to. If the file itself was changed, both see nothing. `appIntegrity` and your server look at that.
- **It is not continuous.** A change that is undone between two checks is missed.
- On iOS, code and tables were only tested in the Simulator, and not on an iPhone or with a jailbreak.
- On Android, hidden libraries are not reported on devices that translate code of another processor,
  because the translated libraries are never in the linker's list.

## Cost

It runs outside the main thread. It takes about as long as `hooks`, because comparing the code is the slow
part. Another check of either one within a second uses the same scan.
Measure your own app with [benchmark.dart](../example/lib/benchmark.dart), in a release build. Do not repeat
it every second or two with `recheckInterval`.

## Before you lock the app because of it

1. Turn it on and only [report](server.md) it.
2. Look at what honest users send. Names of your own SDKs are usually false alarms.
3. Then use it for single actions, together with other evidence, and only later for the whole app.

In debug builds, Flutter itself makes code in memory. Test with a release build.
