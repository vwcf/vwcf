// Checks that the migrations create the same schema in D1 as upstream's SQLite migrations
// do in SQLite. Applies the migrations to a fresh local D1 database to compare.

import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CACHE, readPin, run, wrangler } from './lib.mjs';

const SCHEMA_QUERY = "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name";
// Tables D1 and wrangler add for their own use
const INTERNAL = /^(_cf_|d1_migrations|sqlite_)/;

const { vaultwarden } = readPin();
const checkout = join(CACHE, 'vaultwarden');
if (!existsSync(checkout)) throw new Error('Run `pnpm upstream:sync` first, it checks out upstream');
run('git', ['-C', checkout, 'checkout', '--quiet', '--force', vaultwarden.commit]);

// Upstream, in SQLite
const sqlite = new DatabaseSync(':memory:');
const source = join(checkout, 'migrations', 'sqlite');
for (const name of readdirSync(source).sort()) {
  const file = join(source, name, 'up.sql');
  if (existsSync(file)) sqlite.exec(readFileSync(file, 'utf8'));
}
const expected = sqlite.prepare(SCHEMA_QUERY).all();

// vwcf, in a fresh local D1 database
const state = mkdtempSync(join(tmpdir(), 'vwcf-db-check-'));
try {
  const local = (...args) =>
    wrangler([...args, '--local', '--persist-to', state], {
      env: { ...process.env, CI: 'true' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  local('d1', 'migrations', 'apply', 'DB');
  const output = JSON.parse(local('d1', 'execute', 'DB', '--json', '--command', SCHEMA_QUERY));
  const actual = output[0].results.filter((row) => !INTERNAL.test(row.name));

  const normalize = (rows) => rows.map((row) => `${row.type} ${row.name}: ${row.sql.replace(/\s+/g, ' ').trim()}`);
  const want = normalize(expected);
  const got = normalize(actual);
  const missing = want.filter((line) => !got.includes(line));
  const extra = got.filter((line) => !want.includes(line));

  if (missing.length || extra.length) {
    for (const line of missing) console.error(`- ${line}`);
    for (const line of extra) console.error(`+ ${line}`);
    console.error(`The D1 schema differs from Vaultwarden ${vaultwarden.tag}'s SQLite schema`);
    process.exitCode = 1;
  } else {
    console.log(`The D1 schema matches Vaultwarden ${vaultwarden.tag}'s SQLite schema (${want.length} objects)`);
  }
} finally {
  rmSync(state, { recursive: true, force: true });
}
