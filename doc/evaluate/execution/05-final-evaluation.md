# Evaluation

State of 1.11.0, on 2 January 2027.

| | |
|---|---|
| Findings, fixed and open | [02](02-security-findings.md) |
| Tests, devices, performance and CI | [03](03-test-results.md) |
| Package, app, server and system | [04](04-owasp-mapping.md) |
| Callbacks, the life of the monitoring and errors | [Start with callbacks](../../callbacks.md) |
| What the package cannot do | [Limits](../../limits.md) |

## The public API

| | |
|---|---|
| New | `initialize`, `SecurityCallbacks` with one function for each of the 29 threats and for the malware scan, start, stop and change of listeners, required evidence, continuous verification, `decides` |
| Removed or renamed | Nothing. Compared with 1.10.0 by a tool |
| Behaves differently | A field that the server leaves out is a fallback. `devMode` on iOS is `notSupported` |
| Engine | One. Callbacks are another listener of the monitors that the streams use |

## By area

*From the code* is an opinion after reading it. *Measured* is what a test has shown. They are not the same,
and there is no score, because nobody has measured how often the checks are right on real phones.

| Area | From the code | Measured |
|---|---|---|
| Architecture | Strong. One engine, and results that say who decided | Order, repeats, stop and change of the config, in unit tests |
| Android | Strong. Many sources for each check, and direct system calls | Clean and with single signs of root, on emulators |
| iOS | Good. Less is visible to an app there | Only in the Simulator, where `root` cannot run |
| Resistance at runtime | Moderate by nature. Someone who controls the device can change the app | One older test with LSPosed |
| Network | Strong for the pinned client. Other clients of the app are not covered | Unit tests with real TLS connections |
| Attestation | Strong design. The value is on your server | Only with a made-up server |
| Risk | Good. It can ask for evidence, and explains its outcome. The example policies are not tuned | Unit tests |
| Use by developers | Good. One call, and mistakes are named | Both examples compile |
| Tests | Good for the logic, weak for real devices | See [03](03-test-results.md) |
| Documentation | Complete for the public API | All internal links were checked |

## Is it ready?

| Use | Ready? |
|---|---|
| Find problems and report them | Yes |
| Warn users, or ask for a second step | Yes, after you have looked at your own reports |
| Close the app on `root`, `hooks` or `appIntegrity` | Not for everyone at once. First report only, then [step by step](../../getting_started.md#turn-it-on-step-by-step) |
| The only protection of a payment | No. Your server has to decide |

**Before 1.11.0 is released:** run the CI once on GitHub.
**Before a version is called production-ready:** O-01 and O-02 of the [findings](02-security-findings.md).

The changes only add to the API, so 1.11.0 is a minor version. The changelog names the changed meaning of a
field that the server leaves out.
