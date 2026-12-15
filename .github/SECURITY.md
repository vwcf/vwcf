# Security policy

## Supported versions

Fixes go into `main` and the latest release.

## Reporting a vulnerability

Please do not open a public issue. Report vulnerabilities privately via the repository's
**Security** tab (**Report a vulnerability**).

Include what is affected, how to reproduce it, the impact, and the vwcf version or commit you
tested.

## Scope

In scope:

- Authentication, JWT signing/verification, two-step login (2FA), or rate-limiting bypasses.
- Authorization bugs exposing another user's vault data, attachments, Sends, or account settings.
- Secrets (`RSA_KEY`, `SMTP_PASSWORD`, `PUSH_INSTALLATION_KEY`, `YUBICO_SECRET_KEY`, `DUO_SKEY`)
  or password hashes leaking into logs or responses.
- SQL injection in D1 queries or path/key traversal in R2 storage.
- Vulnerabilities specific to vwcf's Cloudflare Workers port or build scripts.

Upstream vulnerabilities in Vaultwarden or Bitwarden clients should also be reported to their
respective security teams.
