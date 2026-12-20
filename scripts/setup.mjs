// Creates the RSA key used to sign login tokens, like Vaultwarden's rsa_key.pem,
// and syncs any configured `WORKER_*` secrets from the environment.
//
//   pnpm run setup                     store RSA_KEY as a secret of the deployed Worker
//   pnpm run setup -- --config <file>  use a custom wrangler config file
//   pnpm run setup --local             store it in .dev.vars, for `pnpm dev`
//
// Supported optional Worker secret environment variables:
//   WORKER_RSA_KEY                replaces RSA_KEY (otherwise an existing RSA_KEY is kept)
//   WORKER_ADMIN_TOKEN            sets ADMIN_TOKEN (also accepts ADMIN_TOKEN)
//   WORKER_PUSH_INSTALLATION_KEY  sets PUSH_INSTALLATION_KEY
//   WORKER_YUBICO_SECRET_KEY      sets YUBICO_SECRET_KEY
//   WORKER_DUO_SKEY               sets DUO_SKEY
//   WORKER_SMTP_PASSWORD          sets SMTP_PASSWORD
//   WORKER_HIBP_API_KEY           sets HIBP_API_KEY

import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, parseJsonLoose, wrangler } from './lib.mjs';

const WORKER_SECRET_NAMES = [
  'ADMIN_TOKEN',
  'PUSH_INSTALLATION_KEY',
  'YUBICO_SECRET_KEY',
  'DUO_SKEY',
  'SMTP_PASSWORD',
  'HIBP_API_KEY',
];

function parseArgs(argv) {
  let local = false;
  let configPath = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--local') local = true;
    else if (argv[i] === '--config' && argv[i + 1]) configPath = argv[++i];
    else if (argv[i] !== '--') throw new Error(`Unknown argument: ${argv[i]}`);
  }
  return { local, configPath };
}

function generateKey() {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  return privateKey;
}

const { local, configPath } = parseArgs(process.argv.slice(2));

if (local) {
  const file = join(ROOT, '.dev.vars');
  const vars = existsSync(file) ? readFileSync(file, 'utf8') : '';
  if (/^RSA_KEY=/m.test(vars)) {
    console.log('.dev.vars already has an RSA_KEY');
  } else {
    const key = JSON.stringify(generateKey());
    writeFileSync(file, `${vars}${vars && !vars.endsWith('\n') ? '\n' : ''}RSA_KEY=${key}\n`, { encoding: 'utf8', mode: 0o600 });
    try {
      chmodSync(file, 0o600);
    } catch {}
    console.log('Created an RSA_KEY in .dev.vars');
  }
} else {
  const configArgs = configPath ? ['--config', configPath] : [];

  const putSecret = (name, value) => {
    wrangler(['secret', 'put', name, ...configArgs], {
      input: value,
      stdio: ['pipe', 'inherit', 'inherit'],
    });
  };

  const rawRsaKey = process.env.WORKER_RSA_KEY ?? '';
  if (rawRsaKey.trim()) {
    putSecret('RSA_KEY', rawRsaKey);
    console.log('Updated the RSA_KEY secret from WORKER_RSA_KEY');
  } else {
    const secrets = parseJsonLoose(
      wrangler(['secret', 'list', '--format', 'json', ...configArgs], {
        stdio: ['ignore', 'pipe', 'inherit'],
      }),
    );
    if (secrets.some((secret) => secret.name === 'RSA_KEY')) {
      console.log('The Worker already has an RSA_KEY secret');
    } else {
      putSecret('RSA_KEY', generateKey());
      console.log('Created the RSA_KEY secret');
    }
  }

  for (const name of WORKER_SECRET_NAMES) {
    const prefixed = process.env[`WORKER_${name}`] ?? '';
    const legacy = name === 'ADMIN_TOKEN' ? (process.env.ADMIN_TOKEN ?? '') : '';
    const value = prefixed.trim() ? prefixed : (legacy.trim() ? legacy : '');
    if (value) {
      putSecret(name, value);
      console.log(`Updated the ${name} secret`);
    }
  }
}
