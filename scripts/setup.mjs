// Creates the RSA key used to sign login tokens, like Vaultwarden's rsa_key.pem.
//
//   pnpm run setup            store it as the RSA_KEY secret of the deployed Worker
//   pnpm run setup --local    store it in .dev.vars, for `pnpm dev`
//
// An existing key is kept. To use the key of an existing Vaultwarden instance instead:
//   pnpm exec wrangler secret put RSA_KEY < data/rsa_key.pem

import { generateKeyPairSync } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, wrangler } from './lib.mjs';

const local = process.argv.includes('--local');

function generateKey() {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  return privateKey;
}

if (local) {
  const file = join(ROOT, '.dev.vars');
  const vars = existsSync(file) ? readFileSync(file, 'utf8') : '';
  if (/^RSA_KEY=/m.test(vars)) {
    console.log('.dev.vars already has an RSA_KEY');
  } else {
    const key = JSON.stringify(generateKey());
    writeFileSync(file, `${vars}${vars && !vars.endsWith('\n') ? '\n' : ''}RSA_KEY=${key}\n`);
    console.log('Created an RSA_KEY in .dev.vars');
  }
} else {
  const secrets = JSON.parse(wrangler(['secret', 'list', '--format', 'json'], { stdio: ['ignore', 'pipe', 'inherit'] }));
  if (secrets.some((secret) => secret.name === 'RSA_KEY')) {
    console.log('The Worker already has an RSA_KEY secret');
  } else {
    wrangler(['secret', 'put', 'RSA_KEY'], { input: generateKey(), stdio: ['pipe', 'inherit', 'inherit'] });
    console.log('Created the RSA_KEY secret');
  }
}
