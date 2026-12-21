# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
(*Security* tab -> *Report a vulnerability*) on this repository. Include affected files or roles, steps to
reproduce and impact. You should receive an acknowledgement within 7 days.

Vulnerabilities in the third-party tools this project installs (Wazuh, Kafka, MISP...) should be reported to
those projects directly; tell us as well if our default configuration makes them exploitable.

## Scope highlights

- Bootstrap server: authentication, TLS pinning, secret storage (vault), event redaction, export and wipe.
- Node installer: privilege handling, file permissions, secrets on disk, hardening and its undo.
- Generated configurations: anything that exposes a service beyond the trusted network by default.
