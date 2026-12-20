// Deploys vwcf: prepares the web vault (unless --prebuilt), ensures D1/R2 exist,
// applies new D1 migrations, deploys the Worker and ensures RSA_KEY (and optional
// WORKER_* / ADMIN_TOKEN secrets) are set.
//
// Optional environment overrides (used by GitHub Actions `production` environment so
// forks never need to edit wrangler.jsonc):
//   WORKER_NAME           Worker script name (default: wrangler.jsonc `name`, "vwcf")
//   D1_DATABASE_NAME      D1 database name (default: WORKER_NAME or "vwcf")
//   ENABLE_R2             "true" to attach R2 bucket binding STORAGE
//   R2_BUCKET_NAME        R2 bucket name when ENABLE_R2=true (default: WORKER_NAME)
//   ENABLE_EMAIL_BINDING  "true" to attach Cloudflare Email Service binding EMAIL
//   ENABLE_OBSERVABILITY  "true" to enable Workers Observability logs (default: false)
//   CUSTOM_DOMAIN         Custom domain hostname (e.g. vault.example.com)
//   GITHUB_VARS_JSON      JSON map of GitHub Actions `vars`; any `WORKER_<KEY>` (except
//                         `WORKER_NAME`) is forwarded to the Worker as plain-text `<KEY>`
//   WORKER_<SECRET>       Optional Worker secrets uploaded via setup.mjs (WORKER_RSA_KEY,
//                         WORKER_ADMIN_TOKEN, WORKER_PUSH_INSTALLATION_KEY,
//                         WORKER_YUBICO_SECRET_KEY, WORKER_DUO_SKEY, WORKER_SMTP_PASSWORD,
//                         WORKER_HIBP_API_KEY)

import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, extractWorkerPrefixed, parseJsonLoose, readCargoVersion, readWranglerConfig, run, wrangler } from './lib.mjs';

const prebuilt = process.argv.includes('--prebuilt');
const deployConfigPath = join(ROOT, '.wrangler.deploy.json');
const WORKER_SECRET_ENV_NAMES = [
  'WORKER_RSA_KEY',
  'WORKER_ADMIN_TOKEN',
  'WORKER_PUSH_INSTALLATION_KEY',
  'WORKER_YUBICO_SECRET_KEY',
  'WORKER_DUO_SKEY',
  'WORKER_SMTP_PASSWORD',
  'WORKER_HIBP_API_KEY',
];
const RESERVED_WORKER_VARS = new Set(['WORKER_NAME', ...WORKER_SECRET_ENV_NAMES]);

// Keep Worker secret env vars isolated to setup.mjs; strip them (and GITHUB_VARS_JSON)
// from web-vault, cargo/worker-build, and wrangler deploy.
const baseEnv = { ...process.env };
for (const secretEnv of ['ADMIN_TOKEN', 'GITHUB_VARS_JSON', ...WORKER_SECRET_ENV_NAMES]) {
  delete baseEnv[secretEnv];
}
// Build steps (web-vault and Rust/worker-build) must not receive Cloudflare credentials.
const buildEnv = { ...baseEnv };
delete buildEnv.CLOUDFLARE_API_TOKEN;
delete buildEnv.CLOUDFLARE_ACCOUNT_ID;

function envTrim(name) {
  return (process.env[name] ?? '').trim();
}

function isTruthy(name) {
  const val = envTrim(name).toLowerCase();
  return val === 'true' || val === '1' || val === 'yes';
}

function normalizeHostname(raw) {
  let value = raw.trim();
  if (!value) return '';
  if (/^https?:\/\//i.test(value)) {
    value = new URL(value).hostname;
  }
  return value.replace(/\/.*$/, '').toLowerCase();
}

const WORKER_BUILD_VERSION = '0.9.0';

function buildWorker() {
  let installed = false;
  try {
    const out = run('worker-build', ['--version'], { env: buildEnv }).trim();
    installed = new RegExp(`^worker-build\\s+${WORKER_BUILD_VERSION.replaceAll('.', '\\.')}(?:\\s|$)`).test(out);
  } catch {
    installed = false;
  }
  if (!installed) {
    run('cargo', ['install', '-q', '--locked', '--force', `worker-build@=${WORKER_BUILD_VERSION}`], {
      cwd: ROOT,
      stdio: 'inherit',
      env: buildEnv,
    });
  }
  run('worker-build', ['--release'], { cwd: ROOT, stdio: 'inherit', env: buildEnv });
}

function buildDeployConfig(workerVars) {
  const config = readWranglerConfig();
  delete config.$schema;
  // Build runs before wrangler deploy without Cloudflare credentials in env (or --prebuilt is used).
  delete config.build;

  const baseName = config.name || 'vwcf';
  const workerName = envTrim('WORKER_NAME') || baseName;
  config.name = workerName;

  if (Array.isArray(config.d1_databases) && config.d1_databases.length > 0) {
    const defaultDbName = envTrim('WORKER_NAME') ? workerName : config.d1_databases[0].database_name || workerName;
    config.d1_databases[0].database_name = envTrim('D1_DATABASE_NAME') || defaultDbName;
  }

  if (isTruthy('ENABLE_R2')) {
    const bucketName = envTrim('R2_BUCKET_NAME') || workerName;
    config.r2_buckets ??= [];
    if (!config.r2_buckets.some((b) => b.binding === 'STORAGE')) {
      config.r2_buckets.push({ binding: 'STORAGE', bucket_name: bucketName });
    }
  }

  if (isTruthy('ENABLE_EMAIL_BINDING')) {
    config.send_email ??= [];
    if (!config.send_email.some((b) => b.name === 'EMAIL')) {
      config.send_email.push({ name: 'EMAIL' });
    }
  }

  const customDomain = normalizeHostname(envTrim('CUSTOM_DOMAIN'));
  if (customDomain) {
    config.routes ??= [];
    if (!config.routes.some((r) => typeof r === 'object' && r.pattern === customDomain && r.custom_domain)) {
      config.routes.push({ pattern: customDomain, custom_domain: true });
    }
    if (!customDomain.endsWith('.workers.dev') && customDomain !== 'workers.dev') {
      config.workers_dev = false;
    }
  }

  config.observability = {
    ...(config.observability ?? {}),
    enabled: isTruthy('ENABLE_OBSERVABILITY'),
  };

  if (Object.keys(workerVars).length > 0) {
    config.vars = { ...(config.vars ?? {}), ...workerVars };
  }

  return { config, customDomain };
}

function runWranglerCapture(args, env = baseEnv) {
  const bin = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const res = spawnSync(process.execPath, [bin, ...args], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const stdout = res.stdout ?? '';
  const stderr = res.stderr ?? '';
  const detail = [stderr.trim(), stdout.trim(), res.error?.message].filter(Boolean).join('\n');
  return { ok: !res.error && res.status === 0, status: res.status, stdout, stderr, detail };
}

function isNotFoundError(text) {
  return /\b(7404|10006)\b|not found|does not exist|couldn't find|could not find/i.test(text);
}

function isAlreadyExistsError(text) {
  return /\b(7502|10004)\b|already exists|duplicate/i.test(text);
}

function ensureD1Database(dbName) {
  const lookup = () => {
    const res = runWranglerCapture(['d1', 'info', dbName, '--json'], baseEnv);
    if (!res.ok) return { id: null, res };
    const info = parseJsonLoose(res.stdout);
    return { id: info.uuid || info.database_id || null, res };
  };

  const first = lookup();
  if (first.id) return first.id;
  if (!first.res.ok && !isNotFoundError(first.res.detail)) {
    throw new Error(`Failed to look up D1 database "${dbName}":\n${first.res.detail}`);
  }

  console.log(`Creating D1 database "${dbName}"...`);
  const created = runWranglerCapture(['d1', 'create', dbName], { ...baseEnv, CI: 'true' });
  if (created.stdout) process.stdout.write(created.stdout);
  if (created.stderr) process.stderr.write(created.stderr);
  if (!created.ok && !isAlreadyExistsError(created.detail)) {
    throw new Error(`Failed to create D1 database "${dbName}":\n${created.detail}`);
  }

  const second = lookup();
  if (second.id) return second.id;
  throw new Error(`D1 database "${dbName}" was not found after creation:\n${second.res.detail}`);
}

function ensureR2Bucket(bucketName) {
  const info = runWranglerCapture(['r2', 'bucket', 'info', bucketName, '--json'], baseEnv);
  if (info.ok) return;
  if (!isNotFoundError(info.detail)) {
    throw new Error(`Failed to look up R2 bucket "${bucketName}":\n${info.detail}`);
  }

  console.log(`Creating R2 bucket "${bucketName}"...`);
  const created = runWranglerCapture(['r2', 'bucket', 'create', bucketName], { ...baseEnv, CI: 'true' });
  if (created.stdout) process.stdout.write(created.stdout);
  if (created.stderr) process.stderr.write(created.stderr);
  if (!created.ok && !isAlreadyExistsError(created.detail)) {
    throw new Error(`Failed to create R2 bucket "${bucketName}":\n${created.detail}`);
  }
}

function runWranglerDeploy(configPath) {
  const bin = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const res = spawnSync(process.execPath, [bin, 'deploy', '--config', configPath], {
    cwd: ROOT,
    env: baseEnv,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  if (res.status !== 0) {
    throw new Error(`wrangler deploy exited with status ${res.status ?? 'unknown'}`);
  }
  const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  const match = combined.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  return match ? match[0] : null;
}

function writeOutputsAndSummary({ config, customDomain, workersDevUrl, workerVars }) {
  const vaultUrl = customDomain
    ? `https://${customDomain}`
    : (workerVars.DOMAIN ? workerVars.DOMAIN.replace(/\/+$/, '') : workersDevUrl);

  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath && vaultUrl && !/[\r\n]/.test(vaultUrl)) {
    appendFileSync(outputPath, `url=${vaultUrl}\n`, 'utf8');
  }

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;

  const version = readCargoVersion();
  const r2Bucket = config.r2_buckets?.find((b) => b.binding === 'STORAGE')?.bucket_name;
  const hasEmail = Boolean(config.send_email?.some((b) => b.name === 'EMAIL'));
  const dbName = config.d1_databases?.[0]?.database_name ?? 'vwcf';
  const varNames = Object.keys(workerVars).sort();

  const signupsDisabled = workerVars.SIGNUPS_ALLOWED?.toLowerCase() === 'false';
  const lines = [
    `## vwcf ${version} deployed`,
    '',
    `| Setting | Value |`,
    `| --- | --- |`,
    `| Worker | \`${config.name}\` |`,
    `| Deploy mode | ${prebuilt ? 'Prebuilt release bundle' : 'Built from source'} |`,
    `| D1 database | \`${dbName}\` |`,
    `| R2 storage | ${r2Bucket ? `Enabled (\`${r2Bucket}\`)` : 'Disabled'} |`,
    `| Email binding | ${hasEmail ? 'Enabled (`EMAIL`)' : 'Disabled'} |`,
    `| Observability | ${config.observability?.enabled ? 'Enabled' : 'Disabled'} |`,
    ...(varNames.length > 0 ? [`| Synced \`WORKER_*\` vars | ${varNames.map((n) => `\`${n}\``).join(', ')} |`] : []),
    ...(vaultUrl ? [`| Vault URL | ${vaultUrl} |`] : []),
    ...(config.workers_dev !== false && customDomain && workersDevUrl ? [`| workers.dev URL | ${workersDevUrl} |`] : []),
    ...(!signupsDisabled
      ? [
          '',
          '### Next steps (first deploy)',
          '1. Open your vault URL and create your account.',
          '2. Disable public sign-ups by setting `WORKER_SIGNUPS_ALLOWED` to `false` in your `production` GitHub environment (and re-running Deploy), or setting `SIGNUPS_ALLOWED` to `false` in the Cloudflare dashboard.',
          ...(customDomain && !workerVars.DOMAIN
            ? [
                `3. Set \`WORKER_DOMAIN\` (or the Cloudflare \`DOMAIN\` variable) to \`https://${customDomain}\` so email links and background tasks use your custom domain.`,
              ]
            : []),
        ]
      : []),
    '',
  ];
  appendFileSync(summaryPath, `${lines.join('\n')}\n`, 'utf8');
}

const rawVarsJson = (process.env.GITHUB_VARS_JSON ?? '').trim();
if (rawVarsJson) {
  const rawVars = JSON.parse(rawVarsJson);
  for (const secretName of WORKER_SECRET_ENV_NAMES) {
    if (rawVars && typeof rawVars === 'object' && rawVars[secretName]) {
      console.warn(`Warning: ignoring ${secretName} from GitHub variables; configure it as an Environment secret instead.`);
    }
  }
}

const workerVars = extractWorkerPrefixed(rawVarsJson, RESERVED_WORKER_VARS);
if (Object.keys(workerVars).length > 0) {
  console.log(`Applying WORKER_* variables: ${Object.keys(workerVars).sort().join(', ')}`);
}

if (!prebuilt) {
  run(process.execPath, [join(ROOT, 'scripts', 'web-vault.mjs')], {
    stdio: 'inherit',
    env: { ...buildEnv, ...workerVars },
  });
  buildWorker();
} else {
  for (const required of [join(ROOT, 'build', 'index.js'), join(ROOT, 'build', 'index_bg.wasm'), join(ROOT, 'web-vault', 'index.html')]) {
    if (!existsSync(required)) throw new Error(`Prebuilt artifact missing: ${required}`);
  }
}

const { config, customDomain } = buildDeployConfig(workerVars);

if (config.d1_databases?.[0] && !config.d1_databases[0].database_id) {
  const dbId = ensureD1Database(config.d1_databases[0].database_name);
  if (dbId) config.d1_databases[0].database_id = dbId;
}

if (Array.isArray(config.r2_buckets)) {
  for (const bucket of config.r2_buckets) {
    if (bucket.bucket_name) ensureR2Bucket(bucket.bucket_name);
  }
}

writeFileSync(deployConfigPath, `${JSON.stringify(config, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
try {
  const migrate = () => {
    wrangler(['d1', 'migrations', 'apply', 'DB', '--remote', '--config', deployConfigPath], {
      stdio: 'inherit',
      env: { ...baseEnv, CI: 'true' },
    });
    const indexesFile = join(ROOT, 'resources', 'd1-indexes.sql');
    if (existsSync(indexesFile)) {
      wrangler(['d1', 'execute', 'DB', '--remote', '--file', indexesFile, '--config', deployConfigPath], {
        stdio: 'inherit',
        env: { ...baseEnv, CI: 'true' },
      });
    }
  };

  const hasPreResolvedDb = Boolean(config.d1_databases?.[0]?.database_id);
  let migrated = true;
  if (hasPreResolvedDb) {
    migrate();
  } else {
    try {
      migrate();
    } catch {
      // The database may not exist yet before the first deploy if pre-creation was skipped
      migrated = false;
    }
  }

  const workersDevUrl = runWranglerDeploy(deployConfigPath);

  if (!migrated) migrate();

  // Pass full process.env (including WORKER_* secrets) to setup.mjs only
  run(process.execPath, [join(ROOT, 'scripts', 'setup.mjs'), '--config', deployConfigPath], { stdio: 'inherit' });

  writeOutputsAndSummary({ config, customDomain, workersDevUrl, workerVars });
} finally {
  rmSync(deployConfigPath, { force: true });
}
