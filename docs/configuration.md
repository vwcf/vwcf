# Configuration

vwcf uses Vaultwarden's settings, with the same names. You can manage them in three ways:

- **Cloudflare dashboard:** open **Workers & Pages** → **vwcf** → **Settings** → **Variables and
  Secrets**. Deploys keep them. Changes apply within a few seconds.
- **GitHub Actions (`production` environment):** add any variable prefixed with `WORKER_` (for
  example `WORKER_SIGNUPS_ALLOWED`, `WORKER_DOMAIN`, `WORKER__ENABLE_SMTP`) under **Settings** →
  **Environments** → **`production`** → **Environment variables**, and secrets (`WORKER_ADMIN_TOKEN`,
  `WORKER_SMTP_PASSWORD`, etc.) under **Environment secrets**, then run **Deploy**.
- **Local CLI / TUI:** run `sh deploy.sh config` (`.\deploy.ps1 config`).

You can also set them under `vars` in `wrangler.jsonc` when deploying from a local checkout. Those
values override the dashboard values on every deploy.

## Settings

| Variable | Default | Description |
| --- | --- | --- |
| `DOMAIN` | The URL of the Worker | The URL of your vault, for example `https://vault.example.com`. Set it when you use a custom domain. |
| `DISABLE_ADMIN_TOKEN` | `false` | Allow access to `/admin` without an `ADMIN_TOKEN`. Only use this when `/admin` is protected externally (for example with Cloudflare Access). |
| `ADMIN_SESSION_LIFETIME` | `20` | Minutes before an `/admin` panel session cookie expires (at least `1`). |
| `SIGNUPS_ALLOWED` | `true` | Whether anyone can create an account. Set it to `false` once you have created yours. |
| `INVITATIONS_ALLOWED` | `true` | Controls whether admins can invite new users and whether invited users can complete registration. |
| `INVITATION_ORG_NAME` | `Vaultwarden` | Organization name shown in admin invitation emails. |
| `SIGNUPS_DOMAINS_WHITELIST` | | Comma-separated email domains, like `example.com,example.org`. When set, only addresses from these domains can create an account, even when `SIGNUPS_ALLOWED` is `false`. |
| `SIGNUPS_VERIFY` | `false` | Require email verification during registration and before logging in (when email is configured). |
| `SIGNUPS_VERIFY_RESEND_TIME` | `3600` | Minimum seconds between automatic verification email resends on unverified login attempts. |
| `SIGNUPS_VERIFY_RESEND_LIMIT` | `6` | Maximum automatic verification emails resent on unverified login attempts (`0` means no limit). |
| `INVITATION_EXPIRATION_HOURS` | `120` | Hours before admin invitation links, signup/account email verification links, and account deletion recovery links expire (at least `1`). |
| `EMAIL_CHANGE_ALLOWED` | `true` | Whether users can change their account email address. |
| `PASSWORD_HINTS_ALLOWED` | `true` | Whether users can set a password hint. |
| `SHOW_PASSWORD_HINT` | `false` | When email is disabled, return the user's password hint directly in the API response instead of emailing it. |
| `REQUIRE_DEVICE_EMAIL` | `false` | Fail logins from new devices if the login notification email cannot be sent. |
| `INCOMPLETE_2FA_TIME_LIMIT` | `3` | Minutes before an abandoned two-step login triggers a warning email via the cron trigger (`0` disables). |
| `SENDS_ALLOWED` | `true` | Whether users can create or edit Bitwarden Sends. Existing Sends can still be deleted. |
| `USER_ATTACHMENT_LIMIT` | | Max kilobytes of attachment storage per user. Set to `0` to disable attachments. |
| `USER_SEND_LIMIT` | | Max kilobytes of file Send storage per user. Set to `0` to disable file Sends. |
| `PASSWORD_ITERATIONS` | `100000` | Iterations of the server-side password hash, at least 100000. Higher values need the Workers Paid plan. Users are updated when they log in. |
| `DISABLE_2FA_REMEMBER` | `false` | Disable the "Remember me" option during two-step login. |
| `TWO_FACTOR_REMEMBER_DAYS` | `30` | Number of days a remembered two-step login device stays valid (`1`–`90`). |
| `AUTHENTICATOR_DISABLE_TIME_DRIFT` | `false` | Require the exact current 30-second TOTP step instead of allowing ±1 step for clock drift. |
| `_ENABLE_YUBICO` | `true` | Controls whether YubiKey OTP two-step login is enabled when `YUBICO_CLIENT_ID` and `YUBICO_SECRET_KEY` are set. |
| `YUBICO_CLIENT_ID` | | Yubico Cloud client ID for YubiKey OTP verification (requires `YUBICO_SECRET_KEY`). |
| `YUBICO_SERVER` | | Custom Yubico OTP validation server URL (`https://...`). |
| `_ENABLE_DUO` | `true` | Controls whether global Duo Web SDK v4 credentials (`DUO_HOST`, `DUO_IKEY`, `DUO_SKEY`) are enabled. Users can still configure per-account Duo keys. |
| `DUO_HOST` | | Global Duo API hostname (`*.duosecurity.com` or `*.duofederal.com`, for example `api-xxxxxxxx.duosecurity.com`). Requires `DUO_IKEY` and `DUO_SKEY`. |
| `DUO_IKEY` | | Global Duo Client ID (IKEY). |
| `_ENABLE_SMTP` | `true` | Master toggle for outbound email (applies to both SMTP and the Cloudflare `EMAIL` binding). |
| `SMTP_HOST` | | SMTP server hostname (connects over Cloudflare Workers TCP sockets). When unset, vwcf uses the `EMAIL` binding if configured. |
| `SMTP_SECURITY` | `starttls` | SMTP TLS mode: `starttls` (default, port `587`), `force_tls` (implicit TLS, port `465`), or `off` (plain TCP, port `25`; note Cloudflare production blocks outbound port 25). |
| `SMTP_PORT` | `587` / `465` / `25` | SMTP server port. Defaults to `587` for `starttls`, `465` for `force_tls`, or `25` for `off`. |
| `SMTP_FROM` | | Sender email address for all outgoing mail. Required whenever `SMTP_HOST` or the `EMAIL` binding is configured. |
| `SMTP_FROM_NAME` | `Vaultwarden` | Display name shown on outgoing emails. |
| `SMTP_USERNAME` | | SMTP authentication username (must be paired with `SMTP_PASSWORD`). |
| `SMTP_AUTH_MECHANISM` | `Plain,Login` | Comma-separated SMTP AUTH preference order from `Plain`, `Login`, `Xoauth2`. |
| `SMTP_TIMEOUT` | `15` | Timeout in seconds for SMTP connections and commands. |
| `HELO_NAME` | `DOMAIN` host | Hostname sent in the SMTP `EHLO` command. |
| `SMTP_EMBED_IMAGES` | `true` | Embed header/footer logos as inline `cid:` attachments instead of linking to `/vw_static/`. |
| `_ENABLE_EMAIL_2FA` | Same as mail enabled | Controls whether email two-step login is enabled (requires a configured mail transport). |
| `EMAIL_TOKEN_SIZE` | `6` | Number of digits in email 2FA and protected-action OTP codes (minimum `6`). |
| `EMAIL_EXPIRATION_TIME` | `600` | Seconds before an email 2FA or protected-action OTP code expires. |
| `EMAIL_ATTEMPTS_LIMIT` | `3` | Maximum failed attempts before an email 2FA or protected-action OTP code is invalidated. |
| `ENABLE_WEBSOCKET` | `true` | Enable live sync over WebSockets (`/notifications/hub` and `/notifications/anonymous-hub`). |
| `PUSH_ENABLED` | `false` | Enable mobile push notifications through Bitwarden's push relay. Requires `PUSH_INSTALLATION_ID` and `PUSH_INSTALLATION_KEY` from [bitwarden.com/host](https://bitwarden.com/host/) (or [bitwarden.eu/host](https://bitwarden.eu/host/)). |
| `PUSH_RELAY_URI` | `https://push.bitwarden.com` | Push relay base URL. Use `https://push.bitwarden.eu` for EU installation keys. |
| `PUSH_IDENTITY_URI` | `https://identity.bitwarden.com` | Identity server base URL for push relay authentication. Use `https://identity.bitwarden.eu` for EU installation keys. |
| `PUSH_INSTALLATION_ID` | | Installation ID for Bitwarden's push relay (can also be set as a secret). |
| `ICON_SERVICE` | `bitwarden` | Where website icons come from: `bitwarden`, `duckduckgo`, `google`, or a URL with `{}` in place of the domain, like `https://icons.example.com/{}.png`. |
| `ICON_REDIRECT_CODE` | `302` | The HTTP redirect to the icon service: `301`, `302`, `307` or `308`. |
| `CLIENT_SUPPRESS_ONBOARDING` | `true` | Hide the welcome dialogs, extension prompts and premium offers in the clients. |
| `FILL_ASSIST_RULES_URL` | `https://fillassist.bitwarden.com` | The source of autofill rules for websites. |
| `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` | | Comma-separated feature flags to enable in the clients. Only the [flags Vaultwarden supports](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L1497) apply. |
| `INCREASE_NOTE_SIZE_LIMIT` | `false` | Allow notes of up to 100,000 characters instead of 10,000. Some clients may not handle them. |

`SIGNUPS_ALLOWED`, `SIGNUPS_DOMAINS_WHITELIST`, `INVITATIONS_ALLOWED`, `ICON_SERVICE`, `PASSWORD_HINTS_ALLOWED`,
`SENDS_ALLOWED`, `DISABLE_2FA_REMEMBER`, `_ENABLE_YUBICO`, `YUBICO_CLIENT_ID`, `_ENABLE_SMTP`,
`SMTP_HOST`, `_ENABLE_EMAIL_2FA`, `EMAIL_CHANGE_ALLOWED`, and `DOMAIN` also affect the web
vault's static CSS or `_headers`. Prebuilt release bundles ship with default static CSS and
headers; to bake custom values into those static files, set them under `vars` in `wrangler.jsonc`
and deploy from source.

## Admin page

The admin page at `/admin` is disabled by default. To enable it, set the `ADMIN_TOKEN` secret via
the Cloudflare dashboard, as `WORKER_ADMIN_TOKEN` in your `production` GitHub environment secrets,
or with the local CLI:

```sh
sh deploy.sh config set-secret ADMIN_TOKEN --generate
```

A long random token (for example `openssl rand -base64 48`) is compared in constant time and works
on the Workers Free plan. Argon2 PHC hashes (`$argon2id$...`) are also supported, though heavy
memory/iteration parameters require the Workers Paid plan and are bounded to fit within the 128 MiB
Worker isolate limit (`m <= 66000` KiB, `t <= 10`, `p <= 4`, which accommodates Vaultwarden's
`-k 65540` example).

Because Cloudflare Workers are stateless, settings shown on `/admin` are read-only — manage them via
Cloudflare Worker variables and secrets instead of a `config.json` file. User management, user
invitations, SMTP testing, and diagnostics all work from `/admin`.

## Email

vwcf supports two outbound email transports:

1. **SMTP over Workers sockets** (works on Workers Free and Paid plans):
   - Set `SMTP_HOST` and `SMTP_FROM` (plus `SMTP_USERNAME` and secret `SMTP_PASSWORD` if your
     provider requires authentication).
   - Use `SMTP_SECURITY=starttls` (port `587`, default) or `SMTP_SECURITY=force_tls` (port `465`).
     Cloudflare blocks outbound connections to port `25` in production and always validates TLS
     certificates against trusted CAs.
2. **Cloudflare Email Service binding** (`EMAIL` binding; sending to arbitrary recipients requires
   the Workers Paid plan):
   - Onboard your sending domain in **Email Service** in the Cloudflare dashboard.
   - Enable the `EMAIL` binding via `ENABLE_EMAIL_BINDING=true` in GitHub Actions, `bindings email enable`
     in the local CLI/TUI, or uncommenting `send_email` in `wrangler.jsonc` when deploying from source.
   - Set `SMTP_FROM` to an address on your verified sending domain, and leave `SMTP_HOST` unset so
     vwcf uses the `EMAIL` binding (if both are configured, `SMTP_HOST` takes precedence).

Note: incomplete two-step login warning emails are dispatched by the Worker's hourly cron trigger
when `DOMAIN` is configured.

## File storage (R2)

Text Sends are stored in D1 and work without extra setup. File attachments and file Sends store
encrypted blobs in Cloudflare R2:

1. Enable **R2 Object Storage** in the Cloudflare dashboard (includes a 10 GB/month free tier;
   Cloudflare requires a payment method on file to activate R2).
2. Enable the `STORAGE` binding via `ENABLE_R2=true` in GitHub Actions, `bindings r2 enable` in the
   local CLI/TUI, or uncommenting `r2_buckets` in `wrangler.jsonc` when deploying from source.

Cloudflare Workers Free limits single HTTP request bodies to 100 MiB. Expired Sends past their
deletion date, expired auth requests, and expired 2FA challenges / Duo contexts are purged
automatically every hour by the Worker's cron trigger.

## Secrets

| Secret | Description |
| --- | --- |
| `RSA_KEY` | The key that signs login sessions, created automatically on first deploy. Changing it logs out every device. |
| `ADMIN_TOKEN` | Enables the `/admin` panel. Accepts a high-entropy random secret (Free plan) or an Argon2 PHC string (Paid plan). |
| `PUSH_INSTALLATION_KEY` | Installation key for Bitwarden's push relay, required when `PUSH_ENABLED` is `true`. |
| `YUBICO_SECRET_KEY` | Yubico Cloud secret key, required when `YUBICO_CLIENT_ID` is set. |
| `DUO_SKEY` | Global Duo Client Secret (SKEY), required when `DUO_HOST` and `DUO_IKEY` are set. |
| `SMTP_PASSWORD` | SMTP authentication password, required when `SMTP_USERNAME` is set. |

## Rate limits

Like Vaultwarden, vwcf limits logins to 10 a minute per IP address (plus 10 two-factor verification
attempts a minute per account, independent of IP), and other requests that don't need an account
to 50 a minute per IP address. To change these, edit `ratelimits` in `wrangler.jsonc`.
