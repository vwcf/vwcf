# Contributing

## Development

You need Node.js 24 with pnpm, Rust (`rustup`; the toolchain in `rust-toolchain.toml` installs
itself), and `openssl` for the end-to-end test.

```sh
pnpm install
pnpm run setup --local   # creates an RSA_KEY in .dev.vars
pnpm dev                 # https://localhost:8787 (self-signed cert, required by the web vault)
```

Checks, also run by CI:

```sh
cargo fmt --check
cargo clippy --target wasm32-unknown-unknown
cargo test
pnpm db:check            # the D1 schema matches upstream's SQLite schema
pnpm test:e2e            # starts a local Worker and uses the Bitwarden CLI against it
```

`VWCF_URL=https://… pnpm test:e2e` runs the end-to-end test against a deployed vwcf instead.
It creates a new account each time.

## Porting from Vaultwarden

vwcf stays close to [Vaultwarden](https://github.com/dani-garcia/vaultwarden) so that upstream
changes can be applied one file at a time:

- **Same path, same names.** A ported file lives at the same path as upstream's
  (`src/api/core/folders.rs`), and keeps its function names, order, comments and response
  JSON. Handler bodies stay as close to upstream as possible.
- **Only the plumbing differs.** Routes are registered with axum instead of Rocket macros.
  Request guards (`Headers`, `ClientIp`, `DbConn`, `Json<T>`, ...) are axum extractors with
  upstream's names. Model methods keep upstream's signatures, with SQL for D1 instead of
  Diesel.
- **Unported features are marked.** Where ported code would call into a feature that isn't
  ported yet, it says so in a comment and behaves as upstream does with the feature turned
  off. It never skips a security check: for example, accounts with two-step login are
  refused rather than logged in without it.
- **Generated files are not edited.** `migrations/` is generated from upstream's
  `migrations/sqlite`, and `src/static/` is copied from upstream, both by `pnpm upstream:sync`.

Runtime differences from upstream:

- Settings are Worker variables, loaded once per isolate (`src/config.rs`).
- `PASSWORD_ITERATIONS` defaults to 100,000. Up to that count, PBKDF2 runs natively through
  WebCrypto; the Workers runtime refuses more. Higher counts use pure Rust, which needs the
  Paid plan's CPU limits.
- Tokens are signed with WebCrypto, which makes `encode_jwt` and the token getters `async`.
- The web vault is served as static assets. `scripts/web-vault.mjs` renders upstream's
  `vaultwarden.css` and security headers for it at build time.

## Upstream releases

`upstream.json` pins the Vaultwarden release vwcf tracks, and the web vault release that
Vaultwarden release uses.

```sh
pnpm upstream:sync          # latest release, or pass a tag: pnpm upstream:sync 1.37.6
```

This updates the pins, the Rust toolchain, `migrations/` and `src/static/`, and prints a
report of the upstream files that changed since the previous pin:

- **Ported files to review:** files vwcf has ported. Apply their upstream changes.
- **New migrations:** already generated. Check that the ported models use the new columns.
- **Not ported yet:** for reference.

The *Upstream sync* workflow runs this every week and opens a pull request with the report as
a checklist. Pull requests opened with the default `GITHUB_TOKEN` don't start CI; configure
`BOT_APP_CLIENT_ID` (variable) and `BOT_APP_PRIVATE_KEY` (secret) in the `automation`
environment to mint a GitHub App token so automated PRs start CI and stay bot-signed.

## Pull requests

Keep them focused, use [Conventional Commits](https://www.conventionalcommits.org/) for PR titles
and conventional branch names (`feat/...`, `fix/...`, `chore/...`, etc.; releases and `CHANGELOG.md`
are automated by [Knope](https://knope.tech/) from `knope.toml`), and run the checks above. By
contributing, you agree to license your work under the AGPL-3.0.
