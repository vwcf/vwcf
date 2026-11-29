// Deploys vwcf: prepares the web vault, applies new D1 migrations, deploys the Worker and
// creates its RSA_KEY secret if it has none yet.
//
// On the first deploy, wrangler creates the D1 database, so the migrations run right after it.

import { join } from 'node:path';
import { ROOT, run, wrangler } from './lib.mjs';

const inherit = { stdio: 'inherit' };
const migrate = () => wrangler(['d1', 'migrations', 'apply', 'DB', '--remote'], { ...inherit, env: { ...process.env, CI: 'true' } });

run(process.execPath, [join(ROOT, 'scripts', 'web-vault.mjs')], inherit);

let migrated = true;
try {
  migrate();
} catch {
  // The database doesn't exist before the first deploy
  migrated = false;
}

wrangler(['deploy'], inherit);

if (!migrated) migrate();

run(process.execPath, [join(ROOT, 'scripts', 'setup.mjs')], inherit);
