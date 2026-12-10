# Deploying vwcf

## First deploy

You need a Cloudflare account, [Node.js](https://nodejs.org/) 24 with
[pnpm](https://pnpm.io/installation), and [Rust](https://rustup.rs/).

```sh
git clone https://github.com/vwcf/vwcf.git
cd vwcf
pnpm install
pnpm exec wrangler login
pnpm run deploy
```

`pnpm run deploy`:

1. Downloads the web vault.
2. Builds and deploys the `vwcf` Worker. On the first deploy, Cloudflare also creates the
   `vwcf` D1 database for it.
3. Creates the database tables, or updates them after an update.
4. Creates an RSA key as the `RSA_KEY` secret of the Worker, unless it has one. The key signs
   login sessions.

When it's done, open the `workers.dev` URL it printed and create your account. Then set
`SIGNUPS_ALLOWED` to `false`, see [configuration](configuration.md).

## Custom domain

1. In the Cloudflare dashboard, open **Workers & Pages** → **vwcf** → **Settings** →
   **Domains & Routes** and add a custom domain, for example `vault.example.com`.
2. Set the `DOMAIN` variable to `https://vault.example.com`.

Log in to your Bitwarden apps with that URL as the server URL.

## Updating

```sh
git pull
pnpm install
pnpm run deploy
```

Your settings, the database and the RSA key are kept.

## Backups

D1 keeps a point-in-time history of your database: 7 days on the Free plan, 30 days on the
Paid plan. See [Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/).

To save a copy of the database, which has the same tables as Vaultwarden's SQLite database:

```sh
pnpm exec wrangler d1 export vwcf --remote --output vwcf.sql
```

Items are encrypted on your devices before they reach vwcf, so the export doesn't contain
them in plain text.

## Using an existing Vaultwarden key

To use the RSA key of a Vaultwarden instance instead of the one `pnpm run deploy` created,
replace the secret. This logs out the devices that logged in with the previous key.

```sh
pnpm exec wrangler secret put RSA_KEY < data/rsa_key.pem
```

## Optional: file attachments and file Sends (R2)

Text Sends work out of the box in D1. To enable cipher attachments and file Sends:

1. Activate **R2 Object Storage** in the Cloudflare dashboard.
2. Uncomment `r2_buckets` in `wrangler.jsonc` and run `pnpm run deploy`. Wrangler creates the
   `vwcf` R2 bucket automatically.

## Optional: email sending

To enable verification emails, login notifications, email two-step login, password hint emails and
account deletion recovery, configure either:

- **SMTP:** set `SMTP_HOST`, `SMTP_FROM` (and `SMTP_USERNAME` / secret `SMTP_PASSWORD`) in Worker
  variables and secrets. Works on Workers Free and Paid plans (ports `587` and `465`).
- **Cloudflare Email Service:** onboard your sending domain in the Cloudflare dashboard, uncomment
  `send_email` in `wrangler.jsonc` (binding `EMAIL`), set `SMTP_FROM`, and run `pnpm run deploy`.
  Sending to arbitrary recipients requires Workers Paid.

See [configuration](configuration.md#email) for all email settings.

## Removing vwcf

```sh
pnpm exec wrangler delete
pnpm exec wrangler d1 delete vwcf
# If you enabled R2 storage:
pnpm exec wrangler r2 bucket delete vwcf
```
