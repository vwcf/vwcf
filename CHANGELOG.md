## 0.1.0 (2026-12-26)

### Features

- run a personal Vaultwarden vault on Cloudflare Workers (#1)
- add vwcf logo and switch to rebranded web vault (#9)
- add account management, device listing, vault import and purge (#11)
- strip Bitwarden onboarding/branding and fix post-rotation key_id (#12)
- add live sync over WebSockets (#13)
- add mobile push notifications via Bitwarden push relay (#14)
- add attachments and Sends (#16)
- add login with device (#17)
- add two-step login (2FA) (#18)
- add email sending (#19)
- add admin page (#23)
- add GitHub Actions and local CLI/TUI deployment (#25)
- disable observability by default with env var opt-in (#30)
- add API key login, trash auto-purge, and HIBP breach check (#33)

### Fixes

- upgrade rsa to 0.10.0 (#15)
- address code scanning alerts (#24)
- security hardening across worker, deploy scripts, and CI (#29)
- prevent Cloudflare quota drain across D1, DO, R2, and Worker endpoints (#31)
