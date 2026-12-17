// Builds a self-contained prebuilt release bundle (`dist/vwcf-v<version>.tar.gz`) for
// zero-dependency local deploys (vwcf.ps1 / vwcf.sh) and fast GitHub Actions deploys.
//
// Usage:
//   pnpm run bundle                 build web-vault + worker WASM, then package dist/
//   pnpm run bundle --skip-build    package existing build/ and web-vault/

import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, relative } from 'node:path';
import { blake3Hex } from './blake3.mjs';
import { DIST, ROOT, computeSourceHash, readCargoVersion, readPin, readWranglerConfig, run, sha256 } from './lib.mjs';

const IGNORED_ASSETS = new Set(['.assetsignore', '_headers', '_redirects']);

// MIME types matching Wrangler's `getContentType` (UTF-8 charset on text/*, application/null fallback).
const MIME_TYPES = {
  '.avif': 'image/avif',
  '.css': 'text/css; charset=utf-8',
  '.gif': 'image/gif',
  '.htm': 'text/html; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/vnd.microsoft.icon',
  '.jpeg': 'image/jpeg',
  '.jpg': 'image/jpeg',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.mjs': 'text/javascript; charset=utf-8',
  '.mp4': 'video/mp4',
  '.otf': 'font/otf',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
  '.webmanifest': 'application/manifest+json',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.xml': 'application/xml',
};

function getContentType(filePath) {
  return MIME_TYPES[extname(filePath).toLowerCase()] ?? 'application/null';
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(abs);
    else yield abs;
  }
}

function buildWorker() {
  try {
    run('worker-build', ['--version'], { stdio: 'ignore' });
  } catch {
    run('cargo', ['install', '-q', 'worker-build@^0.9'], { cwd: ROOT, stdio: 'inherit' });
  }
  run('worker-build', ['--release'], { cwd: ROOT, stdio: 'inherit' });
}

function buildWebVaultDefault() {
  // Strip any vwcf setting overrides so the release bundle always contains default static assets.
  const cleanEnv = { ...process.env };
  for (const key of [
    'SIGNUPS_ALLOWED',
    'SIGNUPS_DOMAINS_WHITELIST',
    'INVITATIONS_ALLOWED',
    'ICON_SERVICE',
    'PASSWORD_HINTS_ALLOWED',
    'SENDS_ALLOWED',
    'DISABLE_2FA_REMEMBER',
    '_ENABLE_YUBICO',
    'YUBICO_CLIENT_ID',
    '_ENABLE_SMTP',
    'SMTP_HOST',
    '_ENABLE_EMAIL_2FA',
    'EMAIL_CHANGE_ALLOWED',
    'DOMAIN',
    'ALLOWED_IFRAME_ANCESTORS',
    'ALLOWED_CONNECT_SRC',
  ]) {
    delete cleanEnv[key];
  }
  run(process.execPath, [join(ROOT, 'scripts', 'web-vault.mjs')], { cwd: ROOT, stdio: 'inherit', env: cleanEnv });
}

function shellEscape(value) {
  return `'${String(value).replaceAll("'", "'\\''")}'`;
}

function parseArgs(argv) {
  let skipBuild = false;
  let outDir = DIST;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--skip-build') skipBuild = true;
    else if (argv[i] === '--out' && argv[i + 1]) outDir = argv[++i];
    else if (argv[i] === '--print-source-hash') {
      console.log(computeSourceHash());
      process.exit(0);
    } else if (argv[i] === '--print-version') {
      console.log(readCargoVersion());
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${argv[i]}`);
    }
  }
  return { skipBuild, outDir };
}

const { skipBuild, outDir } = parseArgs(process.argv.slice(2));

if (!skipBuild) {
  buildWebVaultDefault();
  buildWorker();
}

const indexJs = join(ROOT, 'build', 'index.js');
const indexWasm = join(ROOT, 'build', 'index_bg.wasm');
const webVaultDir = join(ROOT, 'web-vault');
const migrationsDir = join(ROOT, 'migrations');

for (const required of [indexJs, indexWasm, join(webVaultDir, 'index.html'), join(webVaultDir, '_headers')]) {
  if (!existsSync(required)) throw new Error(`Missing build artifact: ${relative(ROOT, required)}`);
}

const version = readCargoVersion();
const srcSha256 = computeSourceHash();
const pin = readPin();
const wranglerConfig = readWranglerConfig();
const migrations = readdirSync(migrationsDir)
  .filter((name) => name.endsWith('.sql'))
  .sort();

// Build Cloudflare Workers Static Assets manifest using Wrangler's exact BLAKE3 scheme:
// blake3(base64(file_bytes) + ext_without_dot).slice(0, 32)
const manifest = {};
const metaRows = [];
const assetFiles = [...walk(webVaultDir)].sort((a, b) =>
  relative(webVaultDir, a).replaceAll('\\', '/').localeCompare(relative(webVaultDir, b).replaceAll('\\', '/')),
);

for (const absPath of assetFiles) {
  const relPosix = relative(webVaultDir, absPath).replaceAll('\\', '/');
  if (IGNORED_ASSETS.has(relPosix)) continue;

  const data = readFileSync(absPath);
  const ext = extname(absPath).slice(1);
  const hash = blake3Hex(Buffer.from(data.toString('base64') + ext, 'utf8')).slice(0, 32);
  const size = data.length;
  const contentType = getContentType(absPath);

  manifest[`/${relPosix}`] = { hash, size };
  metaRows.push(`${hash}\t${relPosix}\t${size}\t${contentType}`);
}

const doBinding = wranglerConfig.durable_objects?.bindings?.[0] ?? {
  name: 'NOTIFICATIONS',
  class_name: 'NotificationHub',
};
const doMigration = wranglerConfig.migrations?.[wranglerConfig.migrations.length - 1] ?? {
  tag: 'v1',
  new_sqlite_classes: ['NotificationHub'],
};

const bundleInfo = {
  version,
  src_sha256: srcSha256,
  vaultwarden: pin.vaultwarden.tag,
  webVault: pin.webVault.version.replace(/^v/, ''),
  compatibility_date: wranglerConfig.compatibility_date,
  main_module: 'index.js',
  wasm_module: 'index_bg.wasm',
  run_worker_first: wranglerConfig.assets?.run_worker_first ?? [],
  crons: wranglerConfig.triggers?.crons ?? ['0 * * * *'],
  durable_object: {
    binding: doBinding.name,
    class_name: doBinding.class_name,
    migration_tag: doMigration.tag,
    new_sqlite_classes: doMigration.new_sqlite_classes ?? [doBinding.class_name],
  },
  ratelimits: wranglerConfig.ratelimits ?? [],
  migrations,
  asset_count: metaRows.length,
};

const bundleEnv = [
  `VWCF_VERSION=${shellEscape(bundleInfo.version)}`,
  `VWCF_SRC_SHA256=${shellEscape(bundleInfo.src_sha256)}`,
  `VWCF_VAULTWARDEN=${shellEscape(bundleInfo.vaultwarden)}`,
  `VWCF_WEB_VAULT=${shellEscape(bundleInfo.webVault)}`,
  `VWCF_COMPATIBILITY_DATE=${shellEscape(bundleInfo.compatibility_date)}`,
  `VWCF_DO_BINDING=${shellEscape(bundleInfo.durable_object.binding)}`,
  `VWCF_DO_CLASS=${shellEscape(bundleInfo.durable_object.class_name)}`,
  `VWCF_DO_MIGRATION_TAG=${shellEscape(bundleInfo.durable_object.migration_tag)}`,
  `VWCF_CRON=${shellEscape(bundleInfo.crons[0] ?? '0 * * * *')}`,
  `VWCF_ASSET_COUNT=${bundleInfo.asset_count}`,
  '',
].join('\n');

const headersText = readFileSync(join(webVaultDir, '_headers'), 'utf8');

mkdirSync(outDir, { recursive: true });
const archiveName = `vwcf-v${version}.tar.gz`;
const archivePath = join(outDir, archiveName);

const stage = mkdtempSync(join(tmpdir(), 'vwcf-bundle-'));
try {
  const pkgRoot = join(stage, 'vwcf');
  mkdirSync(join(pkgRoot, 'build'), { recursive: true });
  mkdirSync(join(pkgRoot, 'migrations'), { recursive: true });

  copyFileSync(indexJs, join(pkgRoot, 'build', 'index.js'));
  copyFileSync(indexWasm, join(pkgRoot, 'build', 'index_bg.wasm'));
  for (const name of migrations) {
    copyFileSync(join(migrationsDir, name), join(pkgRoot, 'migrations', name));
  }
  cpSync(webVaultDir, join(pkgRoot, 'web-vault'), { recursive: true });

  writeFileSync(join(pkgRoot, 'migrations-list.txt'), `${migrations.join('\n')}\n`, 'utf8');
  writeFileSync(join(pkgRoot, 'assets-manifest.json'), JSON.stringify({ manifest }), 'utf8');
  writeFileSync(join(pkgRoot, 'assets-meta.tsv'), `${metaRows.join('\n')}\n`, 'utf8');
  writeFileSync(join(pkgRoot, 'headers.txt'), headersText, 'utf8');
  writeFileSync(join(pkgRoot, 'bundle.json'), `${JSON.stringify(bundleInfo, null, 2)}\n`, 'utf8');
  writeFileSync(join(pkgRoot, 'bundle.env'), bundleEnv, 'utf8');

  run('tar', ['-czf', archivePath, 'vwcf'], { cwd: stage, stdio: 'inherit' });
} finally {
  rmSync(stage, { recursive: true, force: true });
}

const archiveHash = sha256(readFileSync(archivePath));
const archiveSize = statSync(archivePath).size;
writeFileSync(join(outDir, `${archiveName}.sha256`), `${archiveHash}  ${archiveName}\n`, 'utf8');

const releaseMeta = {
  version,
  tag: `v${version}`,
  src_sha256: srcSha256,
  archive: archiveName,
  sha256: archiveHash,
  size: archiveSize,
  vaultwarden: bundleInfo.vaultwarden,
  webVault: bundleInfo.webVault,
};
writeFileSync(join(outDir, 'bundle-meta.json'), `${JSON.stringify(releaseMeta, null, 2)}\n`, 'utf8');

// Stamp release-specific deploy scripts (deploy defaults to this release tag; update still uses latest).
const releaseTag = `v${version}`;
const psSrc = readFileSync(join(ROOT, 'scripts', 'deploy.ps1'), 'utf8');
const psPat = /\$script:DefaultVersion = ''/;
if (!psPat.test(psSrc)) throw new Error('Could not find $script:DefaultVersion placeholder in scripts/deploy.ps1');
writeFileSync(join(outDir, 'deploy.ps1'), psSrc.replace(psPat, `$script:DefaultVersion = '${releaseTag}'`), 'utf8');

const shSrc = readFileSync(join(ROOT, 'scripts', 'deploy.sh'), 'utf8');
const shPat = /^VWCF_DEFAULT_VERSION=""/m;
if (!shPat.test(shSrc)) throw new Error('Could not find VWCF_DEFAULT_VERSION placeholder in scripts/deploy.sh');
writeFileSync(join(outDir, 'deploy.sh'), shSrc.replace(shPat, `VWCF_DEFAULT_VERSION="${releaseTag}"`), 'utf8');

console.log(
  `Bundled ${archiveName} (${(archiveSize / 1024 / 1024).toFixed(1)} MiB, ${metaRows.length} assets, ${migrations.length} migrations, sha256=${archiveHash.slice(0, 12)}…)`,
);
