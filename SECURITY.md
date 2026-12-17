# Security policy

## Scope

- The skills in `skills/` and the files they reference.
- The audit scripts in `skills/axeptio-consent-audit/scripts/`.
- The plugin manifest in `.claude-plugin/` and the CI workflows in `.github/`.

Vulnerabilities in the Axeptio SDKs, the Axeptio API or the Axeptio platform are out of scope here; report them to the same address below.

## Reporting a vulnerability

Email **tech@axeptio.eu** with:

- what is affected (file, skill, version or commit);
- how to reproduce it;
- the impact you expect.

Do not open a public issue or pull request, and do not include real tokens or personal data in your report.

We acknowledge reports within 5 business days and keep you informed until the fix ships.

## Supported versions

Only the latest commit on `main` is supported: the Claude Code plugin installs from it.
