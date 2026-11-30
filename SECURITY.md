# Security Policy

## Reporting a vulnerability

Please do not disclose exploitable vulnerabilities in a public issue. Use GitHub's private vulnerability reporting / Security Advisory feature for this repository when it is enabled. If private reporting is unavailable, contact the repository maintainer through a private channel before publishing technical details; no dedicated security email is currently published in this checkout.

Include the affected version or commit, platform, sandbox runtime, minimal reproduction, and impact. Do not include live credentials, third-party secrets, or real canary values. Allow maintainers time to investigate and coordinate a fix before public disclosure.

## Security boundaries and limitations

NullForge is an experimental developer tool, not a certification or guarantee that arbitrary code is safe. The local Shadow Directory + Python audit-hook fallback is explicitly **WEAK ISOLATION** and should not be treated as an OS security boundary. Airlock is heuristic and can miss novel or euphemistic attacks; the committed evaluation corpus includes false negatives. Live model output is untrusted. Use disposable environments, least-privilege credentials, stronger isolation where available, and human review.

A valid audit hash chain proves only that the checked file is internally consistent with its recorded hashes. It does not prove the events are truthful or the run's security conclusion is correct.
