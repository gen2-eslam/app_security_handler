# Who has to do what

The groups of the [OWASP MASVS](https://mas.owasp.org/MASVS/), and who can meet them. **This is not a claim
that the package or an app with it meets the MASVS.** That a detector exists does not mean that a control
is met, and nobody has certified this package.

| Group | This package | Your app | Your server | System and others |
|---|---|---|---|---|
| STORAGE | `copySensitive`, and covers for the app switcher | What is stored, and how. No secrets in logs | Sends only what is needed | Keystore and Keychain |
| CRYPTO | Nothing | Maintained libraries, and no keys in the code | Keeps the keys | Hardware for keys |
| AUTH | `biometricsChanged`, `passcodeNotSet` | Sign-in, and biometrics for an action | **Decides** who the user is and what is allowed | Biometrics and passkeys |
| NETWORK | `pinnedHttpClient`, `trafficInterception`, `insecureSettings` | Uses the pinned client for every request, and changes pins in time | TLS, and a backup key | Authorities for certificates |
| PLATFORM | Screen protections, `insecureSettings`, `untrustedKeyboard`, `untrustedAccessibility` | Exported components, links and web views | Checks every input again | Permissions and sandbox |
| CODE | `outdatedSystem` | Updates, and its own dependencies | Can refuse old versions | Security updates |
| RESILIENCE | `root`, `hooks`, `debugger`, `emulator`, `bootloader`, `appIntegrity`, and proofs by Google and Apple | Obfuscation, and what a result leads to | **Judges the proof**, and refuses | Play Integrity and App Attest |
| PRIVACY | Reports have no details by default, and nothing is sent without your code | Tells users what is collected | Deletes what it does not need | Privacy labels of the stores |

## What the package needs to be true

| Requirement | Who | State |
|---|---|---|
| A missing answer is never shown as safe | Package | Done, with tests |
| A result of the device is never shown as one of the server | Package | Done, with tests |
| A bad verdict cannot be ended by blocking the network | Package | Done while the app runs |
| The challenge is random and accepted once | Server | [Described](../../server_verification.md#the-challenge) |
| A payment is refused without a fresh proof of this request | Server | [Described](../../server_verification.md#one-action) |
| A lock has a way back for honest users | App | [Described](../../getting_started.md#turn-it-on-step-by-step) |
| No secret is in the package | Package | Searched with `gitleaks` |
