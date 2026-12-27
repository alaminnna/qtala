# Security Policy

**QTala v0.11.0** is a maximum-security design, **not yet independently audited**, and **not 1.0**.
- **OTF Security Lab:** application **#24988** submitted 2026-12-28 (under review).

See the full security model, threat analysis, and honest limits in [docs/SECURITY.md](docs/SECURITY.md).

## Reporting a vulnerability

Report suspected vulnerabilities **privately** before public disclosure:

- **GitHub Security Advisories:** https://github.com/alaminnna/qtala/security/advisories/new
- Include affected version/commit, description, and reproduction steps (malformed-input panics/crashes count).
- Please allow reasonable time for investigation and coordinated disclosure.

Do **not** open a public issue for a suspected security vulnerability.

## Supported versions

| Version | Supported |
|---|---|
| `0.11.x` | Security fixes |
| `< 0.11` | Superseded (v1 sealed ciphertexts remain decryptable) |
