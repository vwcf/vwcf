# vwcf

[Vaultwarden](https://github.com/dani-garcia/vaultwarden) on Cloudflare Workers.

vwcf is a port of Vaultwarden, the Bitwarden-compatible password manager server written in
Rust, to [Cloudflare Workers](https://developers.cloudflare.com/workers/). You use the official
Bitwarden apps, browser extensions and CLI, with a server that runs on Cloudflare: nothing to
host or maintain, and the Workers Free plan is enough for personal use.

vwcf follows Vaultwarden closely. Its code is ported file by file, it uses Vaultwarden's
database schema and setting names, and it serves the same web vault. It currently tracks
**Vaultwarden 1.37.5** with web vault **2026.10.1**.

> [!NOTE]
> vwcf is new. Personal vaults work. Organizations, two-step login, Sends, attachments and
> live sync are not available yet, see [Features](#features).

## Features

| Feature | Status |
| --- | --- |
| Web vault, Bitwarden apps, browser extensions and CLI | ✅ |
| Create an account and log in | ✅ |
| Items and folders: create, edit, move, favorite, archive, trash and restore | ✅ |
| Equivalent domains | ✅ |
| Website icons, through an icon service | ✅ |
| Live sync between devices | Not yet. Clients sync when they open and on demand |
| Change password or KDF, delete account, import | Not yet |
| Two-step login | Not yet. Accounts that use it can't log in |
| Attachments and Sends | Not yet |
| Organizations, collections and emergency access | Not yet |
| Email: verification, invitations and notifications | Not yet |
| Admin page | Not yet |

## Deploy

You need a Cloudflare account, [Node.js](https://nodejs.org/) 24 with
[pnpm](https://pnpm.io/installation), and [Rust](https://rustup.rs/).

```sh
git clone https://github.com/vwcf/vwcf.git
cd vwcf
pnpm install
pnpm exec wrangler login
pnpm run deploy
```

This creates the `vwcf` Worker and its D1 database, and prints the URL of your vault. Open it
and create your account. Then turn off sign-ups by setting the `SIGNUPS_ALLOWED` variable to
`false`, so nobody else can create an account on it.

[docs/deploy.md](docs/deploy.md) covers custom domains, updates and backups.
[docs/configuration.md](docs/configuration.md) lists the settings.

## Cloudflare plans

The Workers Free plan is enough for personal and family use. It allows 100,000 requests a
day, and your vault uses only a few requests per sync.

The Free plan also limits each request to 10 ms of CPU time. Logging in takes more, because
the server hashes your password again. Cloudflare tolerates this occasionally. If logins fail
with error 1102, switch to the Workers Paid plan.

To keep logins within the Free plan, vwcf hashes passwords with 100,000 iterations, the most
the Workers runtime hashes natively. Vaultwarden uses 600,000 by default. Your vault stays
encrypted on your devices in either case. A higher `PASSWORD_ITERATIONS` needs the Paid plan.

## Relationship to Vaultwarden and Bitwarden

vwcf is not affiliated with Vaultwarden, Bitwarden, Inc. or Cloudflare. Please report problems
with vwcf [here](https://github.com/vwcf/vwcf/issues), not to Vaultwarden or Bitwarden.

The web vault is Bitwarden's web client, modified for Vaultwarden by
[vaultwarden/vw_web_builds](https://github.com/vaultwarden/vw_web_builds) and built by
[dani-garcia/bw_web_builds](https://github.com/dani-garcia/bw_web_builds). vwcf serves that
build unchanged. Bitwarden is a trademark of Bitwarden, Inc.

## License

vwcf is licensed under the [GNU Affero General Public License v3.0](LICENSE), like
Vaultwarden, from which it contains ported code. If you run a modified vwcf for other people,
the license requires you to offer them its source code. The web vault is licensed under the
GNU General Public License v3.0.
