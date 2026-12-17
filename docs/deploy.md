# Deploying vwcf

vwcf supports two deployment methods, neither of which requires Node.js or Rust on your machine:

1. **[GitHub Actions](#option-1-github-actions)** — fork the repository, add a Cloudflare API token
   in the `production` environment, and run the workflow. Updates are a single **Sync fork** click.
2. **[Local TUI / CLI](#option-2-local-tui--cli)** — run a standalone PowerShell (`deploy.ps1`) or
   POSIX shell (`deploy.sh`) tool that deploys prebuilt release bundles directly via the Cloudflare
   API.

Both methods create the `vwcf` Worker, provision its D1 database, apply database migrations using
Wrangler's `d1_migrations` table, configure the hourly cleanup cron trigger, and generate the
`RSA_KEY` secret used to sign login sessions. You can switch freely between the two methods at any
time.

## Cloudflare API token

Both methods authenticate with a Cloudflare API token. Create a **Custom Token** in the
[Cloudflare dashboard](https://dash.cloudflare.com/profile/api-tokens) with:

| Scope | Permission | Required |
| --- | --- | --- |
| Account | **Workers Scripts → Edit** | Yes |
| Account | **D1 → Edit** | Yes |
| Account | **Account Settings → Read** | Yes (auto-detects your Account ID) |
| Account | **Workers R2 Storage → Edit** | Optional (file attachments & file Sends) |
| Zone | **Workers Routes → Edit**, **Zone → Read** | Optional (attaching custom domains) |

---

## Option 1: GitHub Actions

### First deploy

1. [Fork `vwcf/vwcf`](https://github.com/vwcf/vwcf/fork) to your GitHub account.
2. In your fork, open **Settings → Environments → New environment** and create **`production`**.
   - Optionally enable **Deployment branches and tags** and restrict deployments to `main`.
   - Under **Environment secrets**, add `CLOUDFLARE_API_TOKEN` with your Cloudflare API token.
   - If your token has access to multiple Cloudflare accounts, also add `CLOUDFLARE_ACCOUNT_ID`
     (as an Environment secret or variable).
3. Open the **Actions** tab, enable workflows if prompted, select **Deploy**, and click
   **Run workflow**.
4. When it finishes, open the vault URL shown in the workflow summary (and in GitHub's
   **Deployments** tab) and create your account.
5. Disable public sign-ups by adding `WORKER_SIGNUPS_ALLOWED` = `false` to the `production`
   environment variables and re-running **Deploy** (or setting `SIGNUPS_ALLOWED` = `false` in the
   Cloudflare dashboard).

> [!NOTE]
> If you deploy from a private mirror on the GitHub Free plan (where GitHub disables environment
> secrets), the workflow still inherits secrets and variables set at the repository level
> (**Settings → Secrets and variables → Actions**).

### Editing Worker settings via `WORKER_*` environment variables and secrets

Any variable in the `production` GitHub Environment prefixed with `WORKER_` (except `WORKER_NAME`,
which sets the Cloudflare Worker script name) is stripped of `WORKER_` and synced directly to the
Worker on deploy. Existing Cloudflare dashboard variables that you don't define with `WORKER_` are
preserved (`keep_vars: true`).

Examples under **Settings → Environments → `production` → Environment variables**:

| GitHub environment variable | Cloudflare Worker variable |
| --- | --- |
| `WORKER_SIGNUPS_ALLOWED` | `SIGNUPS_ALLOWED` |
| `WORKER_DOMAIN` | `DOMAIN` |
| `WORKER_SMTP_HOST` | `SMTP_HOST` |
| `WORKER_SMTP_FROM` | `SMTP_FROM` |
| `WORKER__ENABLE_SMTP` | `_ENABLE_SMTP` (keep both underscores) |
| `WORKER_ICON_SERVICE` | `ICON_SERVICE` |

Any setting from [docs/configuration.md](configuration.md) works the same way.

For encrypted Worker secrets, set the matching `WORKER_*` secret under **Settings → Environments →
`production` → Environment secrets**:

| GitHub environment secret | Cloudflare Worker secret |
| --- | --- |
| `WORKER_ADMIN_TOKEN` | `ADMIN_TOKEN` (enables `/admin`) |
| `WORKER_SMTP_PASSWORD` | `SMTP_PASSWORD` |
| `WORKER_PUSH_INSTALLATION_KEY` | `PUSH_INSTALLATION_KEY` |
| `WORKER_YUBICO_SECRET_KEY` | `YUBICO_SECRET_KEY` |
| `WORKER_DUO_SKEY` | `DUO_SKEY` |
| `WORKER_RSA_KEY` | `RSA_KEY` (only set this to import/replace an existing Vaultwarden key) |

### Deployment options

Configure optional bindings and deployment behavior under **Settings → Environments → `production`
→ Environment variables** (nothing in `wrangler.jsonc` needs to be edited, so syncing your fork
never hits merge conflicts):

| Variable | Scope | Default | Description |
| --- | --- | --- | --- |
| `WORKER_NAME` | `production` | `vwcf` | Custom Cloudflare Worker script name. |
| `D1_DATABASE_NAME` | `production` | `WORKER_NAME` | Custom D1 database name. |
| `ENABLE_R2` | `production` | `false` | Set to `true` to create/attach the `STORAGE` R2 bucket for file attachments and file Sends (activate R2 in Cloudflare first). |
| `R2_BUCKET_NAME` | `production` | `WORKER_NAME` | Custom R2 bucket name when `ENABLE_R2` is `true`. |
| `ENABLE_EMAIL_BINDING` | `production` | `false` | Set to `true` to attach the Cloudflare Email Service `EMAIL` binding. |
| `CUSTOM_DOMAIN` | `production` | | Custom domain hostname to route to the Worker (for example `vault.example.com`). Also set `WORKER_DOMAIN` to `https://vault.example.com`. |
| `DEPLOY_MODE` | `production` | `auto` | `auto` downloads the prebuilt release bundle (~20 s) whenever your fork matches a release and falls back to building from source otherwise. Set to `release` or `source` to force one mode. |
| `AUTO_DEPLOY` | **Repository** | `false` | Set to `true` under **Settings → Secrets and variables → Actions → Variables** to redeploy automatically whenever you click **Sync fork** (push to `main`). Must be a repository variable because GitHub evaluates job triggers before entering the `production` environment. |

### Updating

1. In your fork on GitHub, click **Sync fork → Update branch**.
2. If `AUTO_DEPLOY` is `true`, your Worker redeploys automatically. Otherwise, open
   **Actions → Deploy → Run workflow**.

Your Cloudflare variables, secrets, D1 database, and `RSA_KEY` are kept across updates.

---

## Option 2: Local TUI / CLI

The local tool downloads verified prebuilt bundles from GitHub Releases and talks directly to the
Cloudflare REST API — no Node.js, Rust, Git, or Wrangler installation required.

### Interactive TUI

**Windows (Windows PowerShell 5.1 or PowerShell 7+):**

```powershell
irm https://github.com/vwcf/vwcf/releases/latest/download/deploy.ps1 | iex
```

**macOS / Linux (uses built-in `sh`, `curl`, `tar`, `openssl`, and `perl`/`python3`/`jq`):**

```sh
curl -fsSL https://github.com/vwcf/vwcf/releases/latest/download/deploy.sh | sh
```

Release-attached `deploy.ps1` / `deploy.sh` scripts default `deploy` to that release's tag (so
downloading a script from a specific release deploys that exact version) while `update` always
fetches the latest release. The scripts on `main` (`raw.githubusercontent.com/vwcf/vwcf/main/scripts/deploy.*`)
always default to `latest`.

The menu walks through:

1. **Deploy / Update vwcf** (first deploy or update to the latest release)
2. **Configure settings & secrets** (`SIGNUPS_ALLOWED`, `DOMAIN`, `ADMIN_TOKEN`, SMTP, mobile push,
   or any custom variable/secret)
3. **Manage optional bindings** (enable/disable R2 file storage and Cloudflare Email Service)
4. **Custom domain setup** (attach/detach a domain from your Cloudflare zones and set `DOMAIN`)
5. **Backup database** (export D1 to a local `.sql` file)
6. **Status & diagnostics** (live bindings, applied migration count, `/alive` and `/api/version` check)
7. **Switch worker / credentials**
8. **Remove vwcf** (delete Worker, with separate opt-in prompts for D1 and R2)

Saved tokens are opt-in: on Windows they are encrypted for your Windows user via DPAPI; on
macOS/Linux they are stored in `~/.config/vwcf/config` with mode `0600`. Run `logout` to clear them.

### Non-interactive CLI usage

Download `deploy.ps1` or `deploy.sh` (or pipe with `sh -s -- ...`) to script commands directly. Set
`CLOUDFLARE_API_TOKEN` in your environment (or pass `--token`):

```sh
# First deploy (with optional R2 and Email bindings)
sh deploy.sh deploy --yes
sh deploy.sh deploy --r2 --email --yes

# Update to the latest release (preserves existing R2/Email bindings, vars, secrets, and D1)
sh deploy.sh update --yes

# Close sign-ups and generate an ADMIN_TOKEN for /admin
sh deploy.sh config set SIGNUPS_ALLOWED=false
sh deploy.sh config set-secret ADMIN_TOKEN --generate

# Enable R2 storage or Cloudflare Email Service later
sh deploy.sh bindings r2 enable
sh deploy.sh bindings email enable

# Attach a custom domain (also sets DOMAIN=https://vault.example.com)
sh deploy.sh domain add vault.example.com

# Export D1 database backup
sh deploy.sh backup --output vwcf.sql --yes

# Check status
sh deploy.sh status

# Remove Worker (add --delete-db / --delete-r2 to also delete storage)
sh deploy.sh remove --yes
```

On Windows, replace `sh deploy.sh` with `.\deploy.ps1` using the same subcommands and flags.

---

## Custom domain

- **Local CLI / TUI:** open menu option **4** or run `domain add vault.example.com` (this attaches
  the domain and sets the `DOMAIN` variable automatically).
- **GitHub Actions:** in your `production` environment, set `CUSTOM_DOMAIN` to `vault.example.com`
  and `WORKER_DOMAIN` to `https://vault.example.com`, then run **Deploy**.
- **Cloudflare dashboard:** open **Workers & Pages → vwcf → Settings → Domains & Routes**, add
  `vault.example.com`, and set `DOMAIN` to `https://vault.example.com`.

Log in to your Bitwarden apps with `https://vault.example.com` as the server URL.

## Backups

D1 keeps a point-in-time history of your database: 7 days on the Free plan, 30 days on the Paid
plan. See [Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/).

To save a local SQL copy of the database (same tables as Vaultwarden's SQLite database):

- **Local CLI / TUI:** select **Backup database** or run `sh deploy.sh backup --output vwcf.sql`
  (`.\deploy.ps1 backup --output vwcf.sql`).
- **From a local checkout:** `pnpm exec wrangler d1 export vwcf --remote --output vwcf.sql`.

Items are encrypted on your devices before they reach vwcf, so the export doesn't contain them in
plain text.

## Using an existing Vaultwarden RSA key

To reuse the `rsa_key.pem` of an existing Vaultwarden instance instead of generating a new one
(replacing the key logs out devices signed with the previous key):

- **GitHub Actions:** set `WORKER_RSA_KEY` in your `production` environment secrets, run **Deploy**,
  then remove `WORKER_RSA_KEY` if you don't want it kept in GitHub.
- **Local CLI:** `sh deploy.sh deploy --rsa-key-file data/rsa_key.pem`
  (`.\deploy.ps1 deploy --rsa-key-file data/rsa_key.pem`).
- **From a local checkout:** `pnpm exec wrangler secret put RSA_KEY < data/rsa_key.pem`.

## Optional: file attachments and file Sends (R2)

Text Sends work out of the box in D1. To enable cipher attachments and file Sends:

1. Activate **R2 Object Storage** in the Cloudflare dashboard.
2. Enable the `STORAGE` binding:
   - **GitHub Actions:** set `ENABLE_R2` = `true` in your `production` environment variables and
     run **Deploy**.
   - **Local CLI / TUI:** run `bindings r2 enable` (or enable R2 during first deploy).

## Optional: email sending

To enable verification emails, login notifications, email two-step login, password hint emails and
account deletion recovery, configure either:

- **SMTP:** set `SMTP_HOST`, `SMTP_FROM` (and `SMTP_USERNAME` / secret `SMTP_PASSWORD`) via
  `WORKER_*` variables/secrets in the `production` GitHub environment, the Cloudflare dashboard, or
  the local TUI (**Configure settings & secrets → Configure SMTP email**). Works on Workers Free
  and Paid plans (ports `587` and `465`).
- **Cloudflare Email Service:** onboard your sending domain in the Cloudflare dashboard, enable the
  `EMAIL` binding (`ENABLE_EMAIL_BINDING=true` in `production` environment variables, or
  `bindings email enable` in the local CLI/TUI), and set `SMTP_FROM` (or `WORKER_SMTP_FROM`).
  Sending to arbitrary recipients requires Workers Paid.

See [configuration](configuration.md#email) for all email settings.

## Deploying from a local source checkout

For contributors or custom builds (requires Node.js 24, pnpm, and Rust — see
[CONTRIBUTING.md](../CONTRIBUTING.md)):

```sh
git clone https://github.com/vwcf/vwcf.git
cd vwcf
pnpm install
pnpm exec wrangler login
pnpm run deploy
```
