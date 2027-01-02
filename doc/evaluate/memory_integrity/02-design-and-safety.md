# Design and native safety

## One engine, two checks

`hooks` and `memoryTampering` ask the same probe. Their scans are kept for one second, so that checks which
run together read the memory once. A scan that fails is not kept.

- A strong enough finding counts also if another part failed. The result then has `unchecked:<reason>`.
- Weak findings alone do not count. They stay in `details`.
- Without a finding, a part that did not run makes the result `unknown`.

## Android

`memory_map.h` judges the list of memory and needs nothing from Android, so that it can be tested on a
computer. `native_probe.cpp` reads with direct system calls.

A library that comes or goes during the check would look hidden. So the lists are read twice, and only what
is hidden both times counts.

Libraries for pages of 4 KB on a device with 16 KB share pages with data that stays writable. Their tables
are left out.

## iOS

The kernel gives the protection of each region, and the loader's own segments say which of them have to be
read-only. Imports have to lead into the shared file of the system's libraries. In the Simulator there is no
such file, so the path is compared there.

Writable code outside any library is not reported, because Flutter makes it in debug builds.

## Review of the native code

| Topic | Result |
|---|---|
| Reading memory that goes away | On Android through the kernel (`process_vm_readv`), which gives an error and does not crash. iOS asks the kernel about pages, and reads only the headers of loaded libraries |
| Sizes | Ranges come from the linker or the kernel. Empty and turned around ones are left out |
| A folder entry of size 0 | **Fixed.** It would have been read for ever. The kernel never gives one |
| Text from the kernel | Lines that make no sense are left out. Tested with 20,000 damaged lists |
| The last part of a file that is no full page | Android: not compared. A change there is missed |
| iOS: a library that is removed while the list is read | Possible in theory. Not seen. Open |
| Exceptions and types at run time | Off. The library shows only `JNI_OnLoad` |
| What leaves the native code | Names of libraries and functions. No address and no content |

## `ProtectedValue` was not built

The idea was a value in Dart that notices changes. It was not built, because its promise cannot be kept:

- Dart moves and copies objects. An old copy stays until the memory is used again, and the app cannot
  erase it.
- The value, the key and the check would be in the same process. Who can change one can change all.
- A `String` cannot be erased at all.

Instead: keep what matters on the server, ask for it again before an action, and keep secrets in the
Android Keystore or the iOS Keychain. It can be looked at again if the value never has to be in Dart.
