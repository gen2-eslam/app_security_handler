# How the work was split

The work on memory integrity, requests from other apps, the audit command and the lab was done by a lead and
nine agents. The agents shared one folder, and each could change only its own files. The lead changed every
shared file, such as the public API, the callbacks and the changelog.

| Agent | Work | Result |
|---|---|---|
| Research and repository audit | Public sources, gaps, OWASP | Documents 1 to 4 in [inter_app_security](../inter_app_security) |
| Links and web | `DeepLinkPolicy`, `WebViewPolicy` | Merged |
| Attestation | App access risk, Play Protect | Merged |
| Android IPC | The `ipc` package, more settings | Merged |
| iOS | Rejected requests, senders of web messages, more settings | Merged |
| Auditor | `bin/audit.dart` | Merged |
| Lab | `security_lab/` | Merged. Found one P0 |
| Security review, read only | All changes | 8 findings. 7 corrected, 1 documented |
| Quality review, read only | API, tests, documents | 20 findings. Corrected, apart from the version number |

The lead did the memory integrity, the integration, CI, performance and this evaluation.

- **At the same time:** six agents with separate files, then the lab and the two reviews. Large builds ran one
  after the other, because the computer could not do more.
- **Conflicts:** no file was changed by two agents. The queues for early rejections had other rules on Android
  and iOS, and now both keep the first 20.
- **Reviewers wrote none of the code** that they reviewed.
- Time saved by this was not measured.
