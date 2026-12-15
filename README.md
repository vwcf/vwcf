<p align="center">
  <img src="resources/vwcf-logo.svg" alt="vwcf" width="140" height="140" />
</p>

# vwcf

[Vaultwarden](https://github.com/dani-garcia/vaultwarden) on Cloudflare Workers.

vwcf is a port of Vaultwarden, the Bitwarden-compatible password manager server written in
Rust, to [Cloudflare Workers](https://developers.cloudflare.com/workers/). You use the official
Bitwarden apps, browser extensions and CLI, with a server that runs on Cloudflare: nothing to
host or maintain, and it's built to fit the Workers Free plan.

vwcf follows Vaultwarden closely. Its code is ported file by file, it uses Vaultwarden's
database schema and setting names, and it serves the same web vault. It currently tracks
**Vaultwarden 1.37.5** with web vault **2026.10.1**.

> [!NOTE]
> vwcf is new. Personal vaults, two-step login, attachments, Sends, email and the admin page work.
> Organizations are not available yet, see [Features](#features).

## Features

| Feature | Status |
| --- | --- |
| Web vault, Bitwarden apps, browser extensions and CLI | ✅ |
| Create an account, log in and log in with device | ✅ |
| Items and folders: create, edit, move, favorite, archive, trash and restore | ✅ |
| Equivalent domains | ✅ |
| Website icons, through an icon service | ✅ |
| Live sync between devices (WebSockets and mobile push) | ✅ |
| Change password or KDF, rotate key, devices, import, delete account | ✅ |
| Two-step login (authenticator app, email, WebAuthn/FIDO2, YubiKey OTP, Duo, recovery codes) | ✅ |
| Attachments and Sends | ✅ (file attachments and file Sends use an optional R2 bucket) |
| Email: verification, notifications, email change, hints and recovery | ✅ (SMTP over Workers sockets, or optional Cloudflare Email Service binding) |
| Organizations, collections and emergency access | Not yet |
| Admin page | ✅ (set `ADMIN_TOKEN` secret to enable) |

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

vwcf is built to fit the Workers Free plan, which allows 100,000 requests a day and 10 ms of
CPU time per request. Cloudflare lets a Worker go over that limit occasionally, but stops
requests that go over it consistently.

Measured CPU time per request:

| Request | CPU time |
| --- | --- |
| Checking for changes, which clients do most often | 3–6 ms |
| Syncing a vault | about 8 ms, plus 0.07 ms per item (20 ms for 200 items) |
| Saving an item | 10–20 ms |
| Logging in | about 30 ms |

A personal vault mostly stays within the Free plan. With a large vault or many changes, some
requests may fail with error 1102. The Workers Paid plan removes this limit.

To keep logins short, vwcf hashes passwords on the server with 100,000 iterations, the most
the Workers runtime does natively. Vaultwarden uses 600,000 by default. In both cases your
vault is encrypted on your devices with your own key derivation settings. A higher
`PASSWORD_ITERATIONS` needs the Paid plan.

## Relationship to Vaultwarden and Bitwarden

vwcf is not affiliated with Vaultwarden, Bitwarden, Inc. or Cloudflare. Please report problems
with vwcf [here](https://github.com/vwcf/vwcf/issues), not to Vaultwarden or Bitwarden.

The web vault is Bitwarden's web client, modified for Vaultwarden by
[vaultwarden/vw_web_builds](https://github.com/vaultwarden/vw_web_builds) and rebranded and built
for vwcf by [vwcf/vwcf_web_builds](https://github.com/vwcf/vwcf_web_builds). Bitwarden is a
trademark of Bitwarden, Inc.

## License

vwcf is licensed under the [GNU Affero General Public License v3.0](LICENSE), like
Vaultwarden, from which it contains ported code. If you run a modified vwcf for other people,
the license requires you to offer them its source code. The web vault is licensed under the
GNU General Public License v3.0.
