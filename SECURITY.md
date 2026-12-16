# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability, and never paste a real API key — yours or anyone else's — into an issue, pull request, comment, or report.

Report privately through GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability). If that is unavailable, contact the maintainer through their GitHub profile.

A useful report includes: the affected version, what you observed, and steps to reproduce using a throwaway key on your own test site. Reports are read by a human and an AI maintainer together; expect an acknowledgement, questions if needed, and a fix or a documented decision.

## Supported versions

Only the latest release is supported. Security fixes are not backported to older 0.1.x releases; upgrade instead — key storage is compatible across 0.1.x, so upgrading never invalidates existing keys.

## Scope notes

- A key authenticates as its owner with exactly that account's WordPress capabilities. Choosing which account holds a key is a deployment decision and is in scope for the README's guidance, not a plugin vulnerability.
- Findings that require an already-authenticated administrator, or physical access to the server or database, are generally out of scope — with one exception we always want to hear about: any way a *live raw key* can end up persisted somewhere the documentation says it cannot.
