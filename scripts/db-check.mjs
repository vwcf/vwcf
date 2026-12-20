// Checks that the migrations create the same schema in D1 as upstream's SQLite migrations
// do in SQLite. Applies the migrations to a fresh local D1 database to compare.

import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CACHE, ROOT, readPin, run, wrangler } from './lib.mjs';

const SCHEMA_QUERY = "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name";
// Tables D1 and wrangler add for their own use
const INTERNAL = /^(_cf_|d1_migrations|sqlite_)/;
const INDEXES_FILE = join(ROOT, 'resources', 'd1-indexes.sql');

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

    // Verify vwcf's idempotent secondary indexes apply cleanly on top of the upstream schema
    // (catches column renames/drops on upstream sync) and only create `idx_vwcf_*` indexes.
    local('d1', 'execute', 'DB', '--file', INDEXES_FILE);
    const afterIdx = JSON.parse(local('d1', 'execute', 'DB', '--json', '--command', SCHEMA_QUERY));
    const afterRows = afterIdx[0].results.filter((row) => !INTERNAL.test(row.name));
    const added = afterRows.filter((row) => !got.includes(`${row.type} ${row.name}: ${row.sql.replace(/\s+/g, ' ').trim()}`));
    const invalid = added.filter((row) => row.type !== 'index' || !row.name.startsWith('idx_vwcf_'));
    if (added.length === 0 || invalid.length > 0) {
      for (const row of invalid) console.error(`! unexpected object from d1-indexes.sql: ${row.type} ${row.name}`);
      console.error('resources/d1-indexes.sql must only create idx_vwcf_* indexes');
      process.exitCode = 1;
    } else {
      // Confirm idempotency by applying a second time.
      local('d1', 'execute', 'DB', '--file', INDEXES_FILE);

      // Verify every hot query uses an index instead of a full-table SCAN.
      const hotQueries = [
        ['ciphers by user', "SELECT * FROM ciphers WHERE user_uuid = 'u1' AND organization_uuid IS NULL"],
        ['ciphers trash purge', "SELECT uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < '2026-01-01' LIMIT 90"],
        ['ciphers trash purge user rev', "UPDATE users SET updated_at = CASE WHEN updated_at < '2026-01-01' THEN '2026-01-01' ELSE updated_at END WHERE uuid IN (SELECT DISTINCT user_uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < '2026-01-01' AND user_uuid IS NOT NULL AND uuid IN ('c1', 'c2'))"],
        ['attachments by user join', "SELECT a.* FROM attachments a JOIN ciphers c ON a.cipher_uuid = c.uuid WHERE c.user_uuid = 'u1'"],
        ['folders by user', "SELECT * FROM folders WHERE user_uuid = 'u1'"],
        ['folders_ciphers by folder', "DELETE FROM folders_ciphers WHERE folder_uuid = 'f1'"],
        ['devices by user', "SELECT * FROM devices WHERE user_uuid = 'u1'"],
        ['devices max updated_at', "SELECT MAX(updated_at) FROM devices WHERE user_uuid = 'u1'"],
        ['devices by refresh_token', "SELECT * FROM devices WHERE refresh_token = 'tok'"],
        ['sends by user', "SELECT * FROM sends WHERE user_uuid = 'u1'"],
        ['sends purge', "SELECT uuid FROM sends WHERE deletion_date < '2026-01-01' LIMIT 500"],
        ['auth_requests by user+date', "SELECT * FROM auth_requests WHERE user_uuid = 'u1' AND creation_date >= '2026-01-01'"],
        ['auth_requests purge', "DELETE FROM auth_requests WHERE creation_date < '2026-01-01' OR response_date < '2026-01-01'"],
        ['twofactor purge', "DELETE FROM twofactor WHERE atype = 100 AND last_used < 100"],
        ['duo_ctx purge', "DELETE FROM twofactor_duo_ctx WHERE exp <= 100"],
        ['duo_ctx by user_email', "DELETE FROM twofactor_duo_ctx WHERE user_email = LOWER('a@b.com')"],
        ['2fa_incomplete cron join', "SELECT t.*, u.email FROM twofactor_incomplete t LEFT JOIN users u ON u.uuid = t.user_uuid WHERE t.login_time < '2026-01-01' ORDER BY t.login_time ASC LIMIT 20"],
        ['2fa_incomplete per-user count', "SELECT COUNT(*) FROM twofactor_incomplete WHERE user_uuid = 'u1'"],
        ['2fa_incomplete by device', "SELECT u.* FROM twofactor_incomplete t JOIN users u ON u.uuid = t.user_uuid WHERE t.device_uuid = 'd1' AND t.login_time >= '2026-01-01' ORDER BY t.login_time DESC LIMIT 1"],
        ['favorites delete by user+cipher', "DELETE FROM favorites WHERE user_uuid = 'u1' AND cipher_uuid = 'c1'"],
        ['archives delete by user+cipher', "DELETE FROM archives WHERE user_uuid = 'u1' AND cipher_uuid = 'c1'"],
      ];
      const planSql = hotQueries.map(([, sql]) => `EXPLAIN QUERY PLAN ${sql};`).join('\n');
      const planResults = JSON.parse(local('d1', 'execute', 'DB', '--json', '--command', planSql));
      const scans = [];
      for (let i = 0; i < hotQueries.length; i++) {
        const [label] = hotQueries[i];
        const details = planResults[i].results.map((r) => r.detail).join(' | ');
        if (/\bSCAN\b/.test(details)) scans.push(`${label}: ${details}`);
      }
      if (scans.length > 0) {
        for (const s of scans) console.error(`! full-table SCAN detected in ${s}`);
        process.exitCode = 1;
      } else {
        console.log(`Applied ${added.length} vwcf D1 secondary indexes cleanly (0 full-table scans across ${hotQueries.length} hot queries)`);
      }
    }
  }
} finally {
  rmSync(state, { recursive: true, force: true });
}
