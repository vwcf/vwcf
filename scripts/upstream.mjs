// Syncs vwcf with a Vaultwarden release: regenerates the D1 migrations, copies the
// upstream files used as-is, updates the pins in upstream.json and reports which
// ported files changed upstream since the previous pin.
//
//   pnpm upstream:sync                    latest release
//   pnpm upstream:sync 1.37.5             a specific release tag
//   pnpm upstream:sync --report out.md    also write the report to a file

import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { CACHE, PIN_FILE, ROOT, download, run } from './lib.mjs';

const REPO = 'dani-garcia/vaultwarden';
const WEB_VAULT_REPO = 'vwcf/vwcf_web_builds';
const CHECKOUT = join(CACHE, 'vaultwarden');

// Upstream files vwcf uses unchanged, copied to the same path.
const VENDORED = ['src/static/global_domains.json'];
const VENDORED_DIRS = ['src/static/images', 'src/static/templates/email', 'src/static/templates/scss'];

const args = process.argv.slice(2);
const reportIndex = args.indexOf('--report');
let reportFile = null;
if (reportIndex !== -1) {
  if (reportIndex + 1 >= args.length || !args[reportIndex + 1] || args[reportIndex + 1].startsWith('-')) {
    throw new Error('--report requires an output file path');
  }
  reportFile = args.splice(reportIndex, 2)[1];
}
const tag = args[0] ?? (await latestRelease());
if (!/^[0-9A-Za-z._-]+$/.test(tag) || tag.includes('..')) {
  throw new Error(`Invalid Vaultwarden release tag: ${tag}`);
}

const git = (...a) => run('git', ['-C', CHECKOUT, ...a]).trim();
const previous = existsSync(PIN_FILE) ? JSON.parse(readFileSync(PIN_FILE, 'utf8')) : null;

const commit = checkout(tag);
const migrations = generateMigrations();
copyVendored();
const toolchain = syncToolchain();
const webVault = await pinWebVault(previous?.webVault);

const pin = { vaultwarden: { tag, commit }, webVault };
writeFileSync(PIN_FILE, `${JSON.stringify(pin, null, 2)}\n`);

const report = buildReport(previous?.vaultwarden, pin.vaultwarden, { migrations, toolchain, webVault });
console.log(report);
if (reportFile) writeFileSync(reportFile, report);

async function latestRelease() {
  const headers = { accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers });
  if (!res.ok) throw new Error(`Unable to get the latest ${REPO} release: HTTP ${res.status}`);
  return (await res.json()).tag_name;
}

function checkout(ref) {
  if (existsSync(CHECKOUT)) {
    git('fetch', '--quiet', '--tags', '--force', 'origin');
  } else {
    mkdirSync(CACHE, { recursive: true });
    run('git', ['clone', '--quiet', '--filter=blob:none', '--no-checkout', `https://github.com/${REPO}.git`, CHECKOUT]);
  }
  git('checkout', '--quiet', '--force', `refs/tags/${ref}`);
  return git('rev-parse', 'HEAD');
}

// Upstream's SQLite migrations become D1 migrations with the same names, so the D1
// schema stays identical to a Vaultwarden SQLite database.
function generateMigrations() {
  const source = join(CHECKOUT, 'migrations', 'sqlite');
  const target = join(ROOT, 'migrations');
  rmSync(target, { recursive: true, force: true });
  mkdirSync(target);

  const names = readdirSync(source)
    .filter((name) => existsSync(join(source, name, 'up.sql')))
    .sort();
  for (const name of names) {
    let sql = readFileSync(join(source, name, 'up.sql'), 'utf8').trim();
    // D1 always enforces foreign keys. Rebuilding a table (create, copy, drop, rename)
    // needs the checks deferred until the end of the migration.
    if (/\bDROP\s+TABLE\b/i.test(sql)) sql = `PRAGMA defer_foreign_keys = true;\n\n${sql}`;
    writeFileSync(
      join(target, `${name}.sql`),
      `-- Generated from Vaultwarden migrations/sqlite/${name}/up.sql, do not edit.\n\n${sql}\n`,
    );
  }
  return names;
}

function copyVendored() {
  const files = [...VENDORED];
  for (const dir of VENDORED_DIRS) {
    rmSync(join(ROOT, dir), { recursive: true, force: true });
    for (const name of readdirSync(join(CHECKOUT, dir))) files.push(`${dir}/${name}`);
  }
  for (const file of files) {
    const src = join(CHECKOUT, file);
    if (lstatSync(src).isSymbolicLink()) {
      throw new Error(`Refusing to copy symlink from upstream checkout: ${file}`);
    }
    mkdirSync(dirname(join(ROOT, file)), { recursive: true });
    copyFileSync(src, join(ROOT, file));
  }
}

// Build with the same Rust toolchain as upstream.
function syncToolchain() {
  const match = readFileSync(join(CHECKOUT, 'rust-toolchain.toml'), 'utf8').match(/^channel\s*=\s*"([^"]+)"/m);
  const channel = match?.[1];
  if (!channel || !/^[0-9A-Za-z._-]+$/.test(channel)) {
    throw new Error(`Invalid upstream Rust toolchain channel: ${channel}`);
  }
  const file = join(ROOT, 'rust-toolchain.toml');
  writeFileSync(file, readFileSync(file, 'utf8').replace(/^channel\s*=\s*"[^"]+"/m, `channel = "${channel}"`));
  return channel;
}

// Upstream pins its web vault version in docker/DockerSettings.yaml; vwcf builds it in vwcf/vwcf_web_builds.
async function pinWebVault(current) {
  const settings = readFileSync(join(CHECKOUT, 'docker', 'DockerSettings.yaml'), 'utf8');
  const match = settings.match(/^vault_version:\s*"([^"]+)"/m);
  const version = match?.[1];
  if (!version || !/^v?[0-9A-Za-z._+-]+$/.test(version) || version.includes('..')) {
    throw new Error(`Invalid upstream web vault version: ${version}`);
  }

  const base = `https://github.com/${WEB_VAULT_REPO}/releases/download/${version}`;
  const archive = `vwcf_web_${version}.tar.gz`;
  const sums = (await download(`${base}/sha256sums.txt`)).toString('utf8');
  const listed = sums
    .split(/\r?\n/)
    .map((line) => line.match(/^([0-9a-f]{64})\s+\*?(.+)$/))
    .find((match) => match?.[2] === archive)?.[1];
  if (!listed) throw new Error(`${archive} is missing from sha256sums.txt`);
  if (current?.version === version && current?.sha256 === listed) return current;

  const sha256 = createHash('sha256')
    .update(await download(`${base}/${archive}`))
    .digest('hex');
  if (listed !== sha256) throw new Error(`${archive} does not match its sha256sums.txt entry`);
  return { version, sha256 };
}

function buildReport(from, to, { migrations, toolchain, webVault }) {
  const lines = [`## Sync with Vaultwarden ${to.tag}`, ''];
  lines.push(`- Vaultwarden: ${from ? `${from.tag} → ` : ''}${to.tag} (\`${to.commit.slice(0, 10)}\`)`);
  lines.push(`- Web vault: ${webVault.version}`, `- Rust toolchain: ${toolchain}`, `- Migrations: ${migrations.length}`);

  if (!from || from.commit === to.commit) return `${lines.join('\n')}\n`;

  const changed = git('diff', '--name-status', `${from.commit}..${to.commit}`, '--', 'src', 'migrations/sqlite')
    .split('\n')
    .filter(Boolean)
    .map((line) => line.split('\t'))
    .map(([status, ...paths]) => ({ status: status[0], path: paths.at(-1) }));

  const vendored = (path) => VENDORED.includes(path) || VENDORED_DIRS.some((dir) => path.startsWith(`${dir}/`));
  const ported = changed.filter(({ path }) => path.startsWith('src/') && !vendored(path) && existsSync(join(ROOT, path)));
  const unported = changed.filter(({ path }) => path.startsWith('src/') && !vendored(path) && !existsSync(join(ROOT, path)));
  const newMigrations = changed
    .filter(({ path, status }) => path.endsWith('/up.sql') && status === 'A')
    .map(({ path }) => path.split('/').at(-2));

  const compare = `https://github.com/${REPO}/compare/${from.tag}...${to.tag}`;
  lines.push('', `Upstream changes: ${compare}`);
  lines.push('', '### Ported files to review', '');
  lines.push(...(ported.length ? ported.map(({ status, path }) => `- [ ] \`${path}\` (${status})`) : ['None.']));
  if (newMigrations.length) {
    lines.push('', '### New migrations', '', ...newMigrations.map((name) => `- \`${name}\``));
  }
  lines.push('', '<details><summary>Changed files not ported yet</summary>', '');
  lines.push(...(unported.length ? unported.map(({ status, path }) => `- \`${path}\` (${status})`) : ['None.']));
  lines.push('', '</details>');
  return `${lines.join('\n')}\n`;
}
