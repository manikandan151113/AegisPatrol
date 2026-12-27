# Security policy

AegisPatrol is a prototype for local use. Security fixes are made on `main` only.

## Reporting a vulnerability

Don't put vulnerability details in a public issue. Contact a repository maintainer privately on GitHub. If you have no
private way to reach one, open an issue that only asks for a private contact.

Please include:

- the affected file, endpoint or feature
- steps to reproduce it, using synthetic data
- what an attacker could do with it

## Never include

Real complaints, victim details, evidence files, credentials, or live links to suspicious websites. Defang any address you
need to mention, for example `hxxps://example[.]com`.

## Known limits

- Sign-in is off by default, and there is no built-in HTTPS. Don't expose the app beyond your own machine as it is.
- Evidence hashes detect changes, but can't stop someone with full access to the machine from replacing both file and record.

See the [security requirements](project-context/07_SECURITY_REQUIREMENTS.md) and
[deployment security notes](docs/development/deployment/PERSON_B_DEPLOYMENT_SECURITY.md).
