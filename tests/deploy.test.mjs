// Automated tests for release bundling (scripts/bundle.mjs, scripts/blake3.mjs) and
// both zero-dependency local deployment CLIs (scripts/deploy.ps1 and scripts/deploy.sh)
// against an in-process mock Cloudflare + GitHub Releases HTTP server.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { blake3Hex } from '../scripts/blake3.mjs';
import { ROOT, computeSourceHash, extractWorkerPrefixed, parseJsonLoose, readCargoVersion } from '../scripts/lib.mjs';

const WORK_DIR = mkdtempSync(join(tmpdir(), 'vwcf-deploy-test-'));

// Cleanup temp directory at exit
process.on('exit', () => {
  rmSync(WORK_DIR, { recursive: true, force: true });
});

// --- Multipart parser (minimal RFC 7578 parser for verifying uploaded parts & headers) ---

function parseMultipart(buffer, contentTypeHeader) {
  const m = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(contentTypeHeader || '');
  assert.ok(m, `Missing multipart boundary in Content-Type: ${contentTypeHeader}`);
  const boundary = m[1] || m[2];
  const delim = Buffer.from(`--${boundary}`);
  const parts = [];

  let pos = buffer.indexOf(delim);
  while (pos !== -1) {
    pos += delim.length;
    if (buffer[pos] === 0x2d && buffer[pos + 1] === 0x2d) break; // -- closing boundary
    if (buffer[pos] === 0x0d && buffer[pos + 1] === 0x0a) pos += 2;
    else if (buffer[pos] === 0x0a) pos += 1;

    const next = buffer.indexOf(delim, pos);
    if (next === -1) break;
    let chunk = buffer.subarray(pos, next);
    if (chunk.length >= 2 && chunk[chunk.length - 2] === 0x0d && chunk[chunk.length - 1] === 0x0a) {
      chunk = chunk.subarray(0, chunk.length - 2);
    } else if (chunk.length >= 1 && chunk[chunk.length - 1] === 0x0a) {
      chunk = chunk.subarray(0, chunk.length - 1);
    }

    let sep = chunk.indexOf('\r\n\r\n');
    let sepLen = 4;
    if (sep === -1) {
      sep = chunk.indexOf('\n\n');
      sepLen = 2;
    }
    assert.ok(sep !== -1, 'Malformed multipart part without header/body separator');
    const headerBlock = chunk.subarray(0, sep).toString('utf8');
    const body = chunk.subarray(sep + sepLen);

    const headers = {};
    for (const line of headerBlock.split(/\r?\n/)) {
      const colon = line.indexOf(':');
      if (colon !== -1) {
        headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }
    }
    const disp = headers['content-disposition'] || '';
    const nameMatch = /\bname=(?:"([^"]+)"|([^;\s]+))/.exec(disp);
    const filenameMatch = /\bfilename=(?:"([^"]+)"|([^;\s]+))/.exec(disp);
    parts.push({
      name: nameMatch ? (nameMatch[1] || nameMatch[2]) : null,
      filename: filenameMatch ? (filenameMatch[1] || filenameMatch[2]) : null,
      contentType: headers['content-type'] || '',
      headers,
      body,
    });
    pos = next;
  }
  return parts;
}

// --- Build a tiny synthetic test bundle (fast, deterministic, real format from bundle.mjs) ---

function createTestBundle() {
  const bundleDir = join(WORK_DIR, 'bundle-out');
  const stageRoot = join(WORK_DIR, 'synthetic-bundle');
  const pkgRoot = join(stageRoot, 'vwcf');
  mkdirSync(join(pkgRoot, 'build'), { recursive: true });
  mkdirSync(join(pkgRoot, 'migrations'), { recursive: true });
  mkdirSync(join(pkgRoot, 'web-vault', 'css'), { recursive: true });

  writeFileSync(join(pkgRoot, 'build', 'index.js'), 'export default { fetch() { return new Response("ok"); } };\n');
  writeFileSync(join(pkgRoot, 'build', 'index_bg.wasm'), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  writeFileSync(join(pkgRoot, 'migrations', '0001_init.sql'), 'CREATE TABLE users (uuid TEXT PRIMARY KEY);\n');
  writeFileSync(join(pkgRoot, 'migrations', '0002_second.sql'), 'PRAGMA defer_foreign_keys = true;\nALTER TABLE users ADD COLUMN name TEXT; -- comment\n');
  writeFileSync(join(pkgRoot, 'migrations-list.txt'), '0001_init.sql\n0002_second.sql\n');
  writeFileSync(join(pkgRoot, 'd1-indexes.sql'), 'CREATE INDEX IF NOT EXISTS idx_vwcf_users_name ON users (name);\n');

  const files = [
    ['index.html', '<!doctype html><html><body>vwcf</body></html>\n', 'text/html; charset=utf-8'],
    ['css/vaultwarden.css', '.vw-hide{display:none!important}\n', 'text/css; charset=utf-8'],
    ['app.js', 'console.log("vwcf");\n', 'text/javascript; charset=utf-8'],
  ];
  const manifest = {};
  const metaRows = [];
  for (const [rel, content, ctype] of files) {
    const abs = join(pkgRoot, 'web-vault', rel);
    const data = Buffer.from(content, 'utf8');
    writeFileSync(abs, data);
    const ext = rel.slice(rel.lastIndexOf('.') + 1);
    const hash = blake3Hex(Buffer.from(data.toString('base64') + ext, 'utf8')).slice(0, 32);
    manifest[`/${rel}`] = { hash, size: data.length };
    metaRows.push(`${hash}\t${rel}\t${data.length}\t${ctype}`);
  }
  const headersTxt = '/*\n  X-Content-Type-Options: nosniff\n';
  writeFileSync(join(pkgRoot, 'web-vault', '_headers'), headersTxt);
  writeFileSync(join(pkgRoot, 'headers.txt'), headersTxt);
  writeFileSync(join(pkgRoot, 'assets-manifest.json'), JSON.stringify({ manifest }));
  writeFileSync(join(pkgRoot, 'assets-meta.tsv'), `${metaRows.join('\n')}\n`);

  const bundleInfo = {
    version: '0.1.0-test',
    src_sha256: 'deadbeef',
    vaultwarden: '1.37.5',
    webVault: '2026.10.1',
    compatibility_date: '2026-11-29',
    main_module: 'index.js',
    wasm_module: 'index_bg.wasm',
    run_worker_first: ['/', '/api/*'],
    crons: ['0 * * * *'],
    durable_object: {
      binding: 'NOTIFICATIONS',
      class_name: 'NotificationHub',
      migration_tag: 'v1',
      new_sqlite_classes: ['NotificationHub'],
    },
    ratelimits: [
      { name: 'LOGIN_RATELIMIT', namespace_id: '1001', simple: { limit: 10, period: 60 } },
      { name: 'UNAUTHENTICATED_RATELIMIT', namespace_id: '1002', simple: { limit: 50, period: 60 } },
    ],
    migrations: ['0001_init.sql', '0002_second.sql'],
    asset_count: files.length,
  };
  writeFileSync(join(pkgRoot, 'bundle.json'), JSON.stringify(bundleInfo, null, 2));

  mkdirSync(bundleDir, { recursive: true });
  const archiveName = 'vwcf-v0.1.0-test.tar.gz';
  const archivePath = join(bundleDir, archiveName);
  const tarRes = spawnSync('tar', ['-czf', archivePath, 'vwcf'], { cwd: stageRoot, encoding: 'utf8' });
  assert.equal(tarRes.status, 0, `tar failed: ${tarRes.stderr}`);
  const archiveSha = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
  writeFileSync(join(bundleDir, `${archiveName}.sha256`), `${archiveSha}  ${archiveName}\n`);

  return { archivePath, archiveName, archiveSha, manifest, files };
}

// --- In-process Mock Cloudflare + GitHub Releases Server ---

function startMockServer(bundleFixture) {
  const state = {
    singleAssetMode: false,
    omitSha256Asset: false,
    verifyHttpStatus: null,
    failWorkerDelete: false,
    failNextSettingsPatch: false,
    tokenStatus: 'active',
    accountId: 'acc_test_123456',
    accountName: 'Test Account',
    subdomain: 'testuser',
    d1s: new Map(), // uuid -> { uuid, name, migrations: string[], sqlLog: string[] }
    r2s: new Set(),
    workers: new Map(), // name -> { metadata, bindings: [], secrets: Map, schedules: [], subdomainEnabled, migrationTag }
    domains: new Map(), // id -> { id, hostname, service, zone_id }
    zones: [
      { id: 'zone_other', name: 'other.org' },
      { id: 'zone_example', name: 'example.com' },
    ],
    uploadedAssets: new Map(), // hash -> { contentType, size }
    exportPolls: 0,
    assetSessions: 0,
    releaseRequests: [],
    eventOrder: [],
  };

  function makeJwt(payload) {
    const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${h}.${p}.sig`;
  }

  function json(res, status, body) {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  }

  function cfOk(res, result) {
    json(res, 200, { success: true, errors: [], messages: [], result });
  }

  function cfErr(res, status, code, message) {
    json(res, status, { success: false, errors: [{ code, message }], messages: [], result: null });
  }

  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
      const rawBody = Buffer.concat(chunks);
      const url = new URL(req.url, 'http://127.0.0.1');
      const path = url.pathname;
      const method = req.method;

      // --- Mock GitHub Releases ---
      if (path === '/gh/repos/vwcf/vwcf/releases/latest' || path === '/gh/repos/vwcf/vwcf/releases/tags/v0.1.0-test') {
        state.releaseRequests.push(path);
        const base = `http://127.0.0.1:${server.address().port}`;
        const assets = [
          {
            name: bundleFixture.archiveName,
            browser_download_url: `${base}/dl/${bundleFixture.archiveName}`,
          },
        ];
        if (!state.omitSha256Asset) {
          assets.push({
            name: `${bundleFixture.archiveName}.sha256`,
            browser_download_url: `${base}/dl/${bundleFixture.archiveName}.sha256`,
          });
        }
        return json(res, 200, { tag_name: 'v0.1.0-test', assets });
      }
      if (path === `/dl/${bundleFixture.archiveName}`) {
        res.writeHead(200, { 'Content-Type': 'application/gzip' });
        return res.end(readFileSync(bundleFixture.archivePath));
      }
      if (path === `/dl/${bundleFixture.archiveName}.sha256`) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end(`${bundleFixture.archiveSha}  ${bundleFixture.archiveName}\n`);
      }
      if (path === '/dl/export.sql') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end('-- vwcf test SQL export\nCREATE TABLE users (uuid TEXT PRIMARY KEY);\n');
      }

      // --- Mock Cloudflare API (/cf/...) ---
      if (!path.startsWith('/cf/')) return cfErr(res, 404, 10000, `Unknown path ${path}`);
      const cfPath = path.slice(3);

      // Auth check
      const auth = req.headers.authorization || '';
      if (!auth.startsWith('Bearer ')) return cfErr(res, 401, 10000, 'Unauthorized');

      if (method === 'GET' && cfPath === '/user/tokens/verify') {
        if (state.verifyHttpStatus) {
          return cfErr(res, state.verifyHttpStatus, 10000, `Token verify HTTP ${state.verifyHttpStatus}`);
        }
        return cfOk(res, { id: 'tok_1', status: state.tokenStatus });
      }
      if (method === 'GET' && cfPath === '/accounts') {
        return cfOk(res, [{ id: state.accountId, name: state.accountName }]);
      }
      if (method === 'GET' && cfPath === '/zones') {
        const nameFilter = url.searchParams.get('name');
        const list = nameFilter ? state.zones.filter((z) => z.name === nameFilter) : state.zones;
        return cfOk(res, list);
      }

      const accPrefix = `/accounts/${state.accountId}`;
      if (!cfPath.startsWith(accPrefix)) return cfErr(res, 403, 10000, 'Wrong account');
      const sub = cfPath.slice(accPrefix.length);

      // Workers subdomain
      if (method === 'GET' && sub === '/workers/subdomain') {
        return cfOk(res, { subdomain: state.subdomain });
      }

      // D1 list / create
      if (method === 'GET' && sub === '/d1/database') {
        const filterName = url.searchParams.get('name');
        const list = [...state.d1s.values()].filter((d) => !filterName || d.name === filterName);
        return cfOk(res, list.map((d) => ({ uuid: d.uuid, name: d.name })));
      }
      if (method === 'POST' && sub === '/d1/database') {
        const body = JSON.parse(rawBody.toString('utf8'));
        const uuid = `d1-${state.d1s.size + 1}-${body.name}`;
        const db = { uuid, name: body.name, migrations: [], sqlLog: [] };
        state.d1s.set(uuid, db);
        return cfOk(res, { uuid, name: body.name });
      }

      // D1 query / export / delete
      let m;
      if ((m = /^\/d1\/database\/([^/]+)\/query$/.exec(sub)) && method === 'POST') {
        const db = state.d1s.get(m[1]);
        if (!db) return cfErr(res, 404, 7404, 'DB not found');
        const { sql } = JSON.parse(rawBody.toString('utf8'));
        db.sqlLog.push(sql);
        if (/SELECT\s+name\s+FROM\s+"d1_migrations"/i.test(sql)) {
          return cfOk(res, [{ success: true, results: db.migrations.map((name) => ({ name })) }]);
        }
        if (/SELECT\s+COUNT\(\*\)\s+AS\s+count\s+FROM\s+"d1_migrations"/i.test(sql)) {
          return cfOk(res, [{ success: true, results: [{ count: db.migrations.length }] }]);
        }
        const ins = /INSERT\s+INTO\s+"d1_migrations"\s*\(name\)\s*VALUES\s*\('([^']+)'\)/i.exec(sql);
        if (ins) {
          const migName = ins[1].replaceAll("''", "'");
          if (migName === '0001_init.sql') {
            assert.match(sql, /CREATE TABLE users \(uuid TEXT PRIMARY KEY\);/, '0001_init.sql payload missing CREATE TABLE');
          } else if (migName === '0002_second.sql') {
            assert.match(sql, /PRAGMA defer_foreign_keys = true;/, '0002_second.sql payload missing PRAGMA');
            assert.match(sql, /ALTER TABLE users ADD COLUMN name TEXT;/, '0002_second.sql payload missing ALTER TABLE');
          }
          state.eventOrder.push(`d1-migration:${migName}`);
          db.migrations.push(migName);
        }
        return cfOk(res, [{ success: true, results: [] }]);
      }
      if ((m = /^\/d1\/database\/([^/]+)\/export$/.exec(sub)) && method === 'POST') {
        const db = state.d1s.get(m[1]);
        if (!db) return cfErr(res, 404, 7404, 'DB not found');
        state.exportPolls++;
        if (state.exportPolls === 1) {
          return cfOk(res, { status: 'active', at_bookmark: 'bm-1', messages: ['Starting export'] });
        }
        const base = `http://127.0.0.1:${server.address().port}`;
        return cfOk(res, {
          status: 'complete',
          at_bookmark: 'bm-2',
          result: { signed_url: `${base}/dl/export.sql` },
          messages: ['Complete'],
        });
      }
      if ((m = /^\/d1\/database\/([^/]+)$/.exec(sub)) && method === 'DELETE') {
        state.d1s.delete(m[1]);
        return cfOk(res, {});
      }

      // R2 buckets
      if ((m = /^\/r2\/buckets\/([^/]+)$/.exec(sub))) {
        const name = decodeURIComponent(m[1]);
        if (method === 'GET') {
          if (!state.r2s.has(name)) return cfErr(res, 404, 10006, 'Bucket not found');
          return cfOk(res, { name });
        }
        if (method === 'DELETE') {
          state.r2s.delete(name);
          return cfOk(res, {});
        }
      }
      if (method === 'POST' && sub === '/r2/buckets') {
        const body = JSON.parse(rawBody.toString('utf8'));
        state.r2s.add(body.name);
        return cfOk(res, { name: body.name });
      }

      // Assets upload session
      if ((m = /^\/workers\/scripts\/([^/]+)\/assets-upload-session$/.exec(sub)) && method === 'POST') {
        state.assetSessions++;
        const body = JSON.parse(rawBody.toString('utf8'));
        assert.ok(body.manifest && Object.keys(body.manifest).length > 0, 'Empty asset manifest');
        const missing = Object.values(body.manifest)
          .map((e) => e.hash)
          .filter((h) => !state.uploadedAssets.has(h));
        if (missing.length === 0) {
          return cfOk(res, { jwt: makeJwt({ completion: true }), buckets: [] });
        }
        const uploadJwt = makeJwt({
          upload: true,
          ...(state.singleAssetMode ? { wrangler_single_asset_uploads: true } : {}),
        });
        // Include an empty bucket alongside missing hashes to verify empty-bucket handling
        return cfOk(res, { jwt: uploadJwt, buckets: [[], missing] });
      }

      // Bulk asset upload
      if (method === 'POST' && sub === '/workers/assets/upload' && url.searchParams.get('base64') === 'true') {
        state.eventOrder.push('asset-upload');
        const parts = parseMultipart(rawBody, req.headers['content-type']);
        for (const p of parts) {
          const decoded = Buffer.from(p.body.toString('utf8').trim(), 'base64');
          state.uploadedAssets.set(p.name, { contentType: p.contentType, size: decoded.length });
        }
        return cfOk(res, { jwt: makeJwt({ completion: true, mode: 'bulk' }) });
      }

      // Single asset upload
      if ((m = /^\/workers\/assets\/upload\/([^/]+)$/.exec(sub)) && method === 'POST') {
        state.eventOrder.push('asset-upload');
        state.uploadedAssets.set(m[1], {
          contentType: req.headers['content-type'] || '',
          size: rawBody.length,
        });
        return cfOk(res, { jwt: makeJwt({ completion: true, mode: 'single' }) });
      }

      // Worker service lookup (migration_tag)
      if ((m = /^\/workers\/services\/([^/]+)$/.exec(sub)) && method === 'GET') {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Service not found');
        return cfOk(res, {
          id: m[1],
          default_environment: { script: { migration_tag: w.migrationTag } },
        });
      }

      // Worker settings GET & PATCH
      if ((m = /^\/workers\/scripts\/([^/]+)\/settings$/.exec(sub))) {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Script not found');
        if (method === 'GET') {
          return cfOk(res, {
            bindings: [
              ...w.bindings,
              ...[...w.secrets.keys()].map((name) => ({ type: 'secret_text', name })),
            ],
          });
        }
        if (method === 'PATCH') {
          if (state.failNextSettingsPatch) {
            state.failNextSettingsPatch = false;
            return cfErr(res, 500, 10000, 'Simulated settings PATCH failure');
          }
          const parts = parseMultipart(rawBody, req.headers['content-type']);
          const settingsPart = parts.find((p) => p.name === 'settings');
          assert.ok(settingsPart, 'PATCH /settings missing settings part');
          const patch = JSON.parse(settingsPart.body.toString('utf8'));
          const prevByName = new Map(w.bindings.map((b) => [b.name, b]));
          const nextBindings = [];
          const nextSecrets = new Map();
          for (const b of patch.bindings || []) {
            if (b.type === 'inherit') {
              if (w.secrets.has(b.name)) nextSecrets.set(b.name, w.secrets.get(b.name));
              else if (prevByName.has(b.name)) nextBindings.push(prevByName.get(b.name));
            } else {
              nextBindings.push(b);
            }
          }
          w.bindings = nextBindings;
          w.secrets = nextSecrets;
          return cfOk(res, { bindings: w.bindings });
        }
      }

      // Worker script PUT & DELETE
      if ((m = /^\/workers\/scripts\/([^/]+)$/.exec(sub))) {
        const name = m[1];
        if (method === 'PUT') {
          const parts = parseMultipart(rawBody, req.headers['content-type']);
          const metaPart = parts.find((p) => p.name === 'metadata');
          const jsPart = parts.find((p) => p.name === 'index.js');
          const wasmPart = parts.find((p) => p.name === 'index_bg.wasm');
          assert.ok(metaPart && jsPart && wasmPart, 'Worker PUT missing metadata/index.js/index_bg.wasm');
          const meta = JSON.parse(metaPart.body.toString('utf8'));
          const prev = state.workers.get(name);
          const keptPlain = prev && (meta.keep_bindings || []).includes('plain_text')
            ? prev.bindings.filter((b) => b.type === 'plain_text')
            : [];
          const keptSecrets = prev && (meta.keep_bindings || []).includes('secret_text')
            ? new Map(prev.secrets)
            : new Map();
          const newTag = meta.migrations?.new_tag || prev?.migrationTag || null;
          state.workers.set(name, {
            metadata: meta,
            bindings: [...(meta.bindings || []), ...keptPlain],
            secrets: keptSecrets,
            schedules: prev?.schedules || [],
            subdomainEnabled: prev?.subdomainEnabled || false,
            migrationTag: newTag,
          });
          return cfOk(res, { id: name });
        }
        if (method === 'DELETE') {
          if (state.failWorkerDelete) return cfErr(res, 500, 10000, 'Simulated Worker delete failure');
          state.workers.delete(name);
          return cfOk(res, {});
        }
      }

      // Worker schedules
      if ((m = /^\/workers\/scripts\/([^/]+)\/schedules$/.exec(sub))) {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Script not found');
        if (method === 'GET') return cfOk(res, { schedules: w.schedules });
        if (method === 'PUT') {
          w.schedules = JSON.parse(rawBody.toString('utf8'));
          return cfOk(res, { schedules: w.schedules });
        }
      }

      // Worker subdomain status & enable
      if ((m = /^\/workers\/scripts\/([^/]+)\/subdomain$/.exec(sub))) {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Script not found');
        if (method === 'GET') {
          return cfOk(res, { enabled: w.subdomainEnabled });
        }
        if (method === 'POST') {
          w.subdomainEnabled = Boolean(JSON.parse(rawBody.toString('utf8')).enabled);
          return cfOk(res, { enabled: w.subdomainEnabled });
        }
      }

      // Worker secrets
      if ((m = /^\/workers\/scripts\/([^/]+)\/secrets$/.exec(sub))) {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Script not found');
        if (method === 'GET') {
          return cfOk(res, [...w.secrets.keys()].map((n) => ({ name: n, type: 'secret_text' })));
        }
        if (method === 'PUT') {
          const body = JSON.parse(rawBody.toString('utf8'));
          assert.equal(body.type, 'secret_text');
          w.secrets.set(body.name, body.text);
          return cfOk(res, { name: body.name, type: 'secret_text' });
        }
      }
      if ((m = /^\/workers\/scripts\/([^/]+)\/secrets\/([^/]+)$/.exec(sub)) && method === 'DELETE') {
        const w = state.workers.get(m[1]);
        if (!w) return cfErr(res, 404, 10007, 'Script not found');
        w.secrets.delete(decodeURIComponent(m[2]));
        return cfOk(res, {});
      }

      // Custom domains
      if (sub === '/workers/domains') {
        if (method === 'GET') {
          const svc = url.searchParams.get('service');
          const matches = [...state.domains.values()].filter((d) => !svc || d.service === svc);
          if (matches.length === 0) return cfErr(res, 404, 10007, 'No custom domains');
          return cfOk(res, matches);
        }
        if (method === 'PUT') {
          const body = JSON.parse(rawBody.toString('utf8'));
          const id = `dom_${state.domains.size + 1}`;
          const rec = { id, hostname: body.hostname, service: body.service, zone_id: body.zone_id };
          state.domains.set(id, rec);
          return cfOk(res, rec);
        }
      }
      if ((m = /^\/workers\/domains\/([^/]+)$/.exec(sub)) && method === 'DELETE') {
        state.domains.delete(m[1]);
        return cfOk(res, {});
      }

      cfErr(res, 404, 10000, `Unhandled mock route: ${method} ${sub}`);
      } catch (err) {
        cfErr(res, 500, 99999, `Mock server error: ${err.message}`);
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        server,
        state,
        cfApiBase: `http://127.0.0.1:${port}/cf`,
        ghApiBase: `http://127.0.0.1:${port}/gh`,
        close: () => {
          server.closeAllConnections();
          return new Promise((r) => server.close(r));
        },
      });
    });
  });
}

// --- Test 1: BLAKE3 vectors ---

test('blake3Hex matches official BLAKE3 test vectors', () => {
  const vec = (len) => {
    const b = Buffer.alloc(len);
    for (let i = 0; i < len; i++) b[i] = i % 251;
    return b;
  };
  const cases = [
    [0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'],
    [1, '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213'],
    [64, '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'],
    [1024, '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7'],
    [1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'],
    [2048, 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a'],
    [3072, 'b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2'],
    [102400, 'bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085'],
  ];
  for (const [len, expected] of cases) {
    assert.equal(blake3Hex(vec(len)), expected, `BLAKE3 mismatch at length ${len}`);
  }
});

test('extractWorkerPrefixed maps WORKER_* vars, preserves double underscores, and skips reserved/empty keys', () => {
  const input = JSON.stringify({
    AUTO_DEPLOY: 'true',
    WORKER_NAME: 'my-vwcf',
    WORKER_SIGNUPS_ALLOWED: 'false',
    WORKER_DOMAIN: 'https://vault.example.com',
    WORKER__ENABLE_SMTP: 'true',
    WORKER__ENABLE_EMAIL_2FA: 'false',
    WORKER_EMPTY: '',
    WORKER_NULL: null,
    WORKER_: 'ignored',
    ENABLE_R2: 'true',
  });
  const got = extractWorkerPrefixed(input, new Set(['WORKER_NAME']));
  assert.deepEqual(got, {
    SIGNUPS_ALLOWED: 'false',
    DOMAIN: 'https://vault.example.com',
    _ENABLE_SMTP: 'true',
    _ENABLE_EMAIL_2FA: 'false',
  });
  assert.deepEqual(extractWorkerPrefixed(''), {});
  assert.deepEqual(extractWorkerPrefixed(undefined), {});
});

test('parseJsonLoose ignores leading wrangler [WARNING] lines before JSON payload', () => {
  const raw = '▲ [WARNING] Proxy environment variables detected.\n\n[{"name":"RSA_KEY"}]\n';
  assert.deepEqual(parseJsonLoose(raw), [{ name: 'RSA_KEY' }]);
});

// --- Test 2: scripts/bundle.mjs --skip-build ---

test('scripts/bundle.mjs packages build, web-vault, migrations, and BLAKE3 manifest', (t) => {
  const hasRealBuild =
    existsSync(join(ROOT, 'build', 'index.js')) &&
    existsSync(join(ROOT, 'build', 'index_bg.wasm')) &&
    existsSync(join(ROOT, 'web-vault', 'index.html'));
  if (!hasRealBuild) {
    t.skip('build/ artifacts not present');
    return;
  }

  const outDir = join(WORK_DIR, 'real-bundle-dist');
  const res = spawnSync(process.execPath, [join(ROOT, 'scripts', 'bundle.mjs'), '--skip-build', '--out', outDir], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, `bundle.mjs failed:\n${res.stdout}\n${res.stderr}`);

  const version = readCargoVersion();
  const meta = JSON.parse(readFileSync(join(outDir, 'bundle-meta.json'), 'utf8'));
  assert.equal(meta.version, version);
  assert.equal(meta.src_sha256, computeSourceHash());
  assert.equal(meta.archive, `vwcf-v${version}.tar.gz`);

  const actualSha = createHash('sha256').update(readFileSync(join(outDir, meta.archive))).digest('hex');
  assert.equal(meta.sha256, actualSha);
  const shaFile = readFileSync(join(outDir, `${meta.archive}.sha256`), 'utf8').trim();
  assert.equal(shaFile, `${actualSha}  ${meta.archive}`);

  const extractDir = join(WORK_DIR, 'real-bundle-extract');
  mkdirSync(extractDir, { recursive: true });
  const untar = spawnSync('tar', ['-xzf', join(outDir, meta.archive), '-C', extractDir], { encoding: 'utf8' });
  assert.equal(untar.status, 0, untar.stderr);

  const manifestObj = JSON.parse(readFileSync(join(extractDir, 'vwcf', 'assets-manifest.json'), 'utf8'));
  assert.ok(manifestObj.manifest['/index.html'], 'manifest must include /index.html');
  assert.equal(manifestObj.manifest['/_headers'], undefined, 'manifest must exclude /_headers');
  const indexBytes = readFileSync(join(ROOT, 'web-vault', 'index.html'));
  const expectedIndexHash = blake3Hex(Buffer.from(`${indexBytes.toString('base64')}html`, 'utf8')).slice(0, 32);
  assert.equal(manifestObj.manifest['/index.html'].hash, expectedIndexHash);
  assert.equal(manifestObj.manifest['/index.html'].size, indexBytes.length);

  // Verify release-stamped deploy scripts target v<version>, while main's scripts stay latest
  const stampedPs = readFileSync(join(outDir, 'deploy.ps1'), 'utf8');
  const stampedSh = readFileSync(join(outDir, 'deploy.sh'), 'utf8');
  assert.match(stampedPs, new RegExp(`\\$script:DefaultVersion = 'v${version.replaceAll('.', '\\.')}'`));
  assert.match(stampedSh, new RegExp(`^VWCF_DEFAULT_VERSION="v${version.replaceAll('.', '\\.')}"`, 'm'));
  assert.match(readFileSync(join(ROOT, 'scripts', 'deploy.ps1'), 'utf8'), /\$script:DefaultVersion = ''/);
  assert.match(readFileSync(join(ROOT, 'scripts', 'deploy.sh'), 'utf8'), /^VWCF_DEFAULT_VERSION=""/m);
});

function spawnAsync(cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    const hasInput = options.input !== undefined;
    const child = spawn(cmd, args, { ...options, stdio: [hasInput ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
    if (hasInput) {
      child.stdin.write(options.input);
      child.stdin.end();
    }
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function createMaliciousTarGz(filePath, entryName, { typeflag = '0', linkname = '' } = {}) {
  const hdr = Buffer.alloc(512, 0);
  hdr.write(entryName, 0, Math.min(100, entryName.length), 'utf8');
  hdr.write('0000644\0', 100, 8, 'ascii');
  hdr.write('0000000\0', 108, 8, 'ascii');
  hdr.write('0000000\0', 116, 8, 'ascii');
  hdr.write('00000000000\0', 124, 12, 'ascii');
  hdr.write('00000000000\0', 136, 12, 'ascii');
  hdr.fill(0x20, 148, 156);
  hdr.write(typeflag, 156, 1, 'ascii');
  if (linkname) hdr.write(linkname, 157, Math.min(100, linkname.length), 'utf8');
  hdr.write('ustar\0', 257, 6, 'ascii');
  hdr.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  const tarBuf = Buffer.concat([hdr, Buffer.alloc(1024, 0)]);
  writeFileSync(filePath, gzipSync(tarBuf));
}

// --- Shared Lifecycle Runner for both vwcf.ps1 and vwcf.sh ---

async function runCliLifecycleTest(label, runCli, fixture) {
  const mock = await startMockServer(fixture);
  const cfgHome = mkdtempSync(join(WORK_DIR, `home-${label.replace(/[^a-z0-9]/gi, '_')}-`));
  const env = {
    CLOUDFLARE_API_TOKEN: 'cf-test-token-123',
    VWCF_CF_API_BASE: mock.cfApiBase,
    VWCF_GITHUB_API_BASE: mock.ghApiBase,
    NO_COLOR: '1',
    XDG_CONFIG_HOME: cfgHome,
    APPDATA: cfgHome,
  };

  try {
    // 1. First deploy via mock GitHub Release (tests download + SHA-256 + D1 + migrations + bulk assets + DO migration + cron + RSA_KEY)
    let r = await runCli(['deploy', '--yes'], env);
    assert.equal(r.status, 0, `${label} deploy failed:\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);

    assert.equal(mock.state.d1s.size, 1, 'Expected 1 D1 database created');
    const [db] = mock.state.d1s.values();
    assert.equal(db.name, 'vwcf');
    assert.deepEqual(db.migrations, ['0001_init.sql', '0002_second.sql']);

    // Verify all 3 static assets uploaded with exact UTF-8 Content-Types BEFORE D1 migrations ran
    assert.equal(mock.state.uploadedAssets.size, 3);
    const htmlHash = fixture.manifest['/index.html'].hash;
    assert.equal(mock.state.uploadedAssets.get(htmlHash).contentType, 'text/html; charset=utf-8');
    const firstAssetIdx = mock.state.eventOrder.indexOf('asset-upload');
    const firstMigIdx = mock.state.eventOrder.findIndex((e) => e.startsWith('d1-migration:'));
    assert.ok(firstAssetIdx !== -1 && firstMigIdx !== -1 && firstAssetIdx < firstMigIdx,
      `Expected asset upload before D1 migrations, got order: ${mock.state.eventOrder.join(', ')}`);

    const w = mock.state.workers.get('vwcf');
    assert.ok(w, 'Worker vwcf should be deployed');
    assert.equal(w.migrationTag, 'v1');
    assert.equal(w.metadata.migrations.new_tag, 'v1');
    assert.deepEqual(w.metadata.migrations.steps[0].new_sqlite_classes, ['NotificationHub']);
    assert.equal(w.metadata.assets.config._headers, '/*\n  X-Content-Type-Options: nosniff\n');
    assert.deepEqual(w.metadata.observability, { enabled: false }, 'observability must default to disabled');
    assert.equal(w.subdomainEnabled, true);
    assert.deepEqual(w.schedules, [{ cron: '0 * * * *' }]);

    // Verify generated RSA_KEY is a valid 2048-bit RSA private key usable for RS256 signing
    const rsaPem = w.secrets.get('RSA_KEY');
    assert.ok(rsaPem, 'RSA_KEY secret must be created');
    const privKey = createPrivateKey(rsaPem);
    assert.equal(privKey.asymmetricKeyDetails.modulusLength, 2048);
    const sig = sign('sha256', Buffer.from('vwcf-jwt'), privKey);
    assert.equal(verify('sha256', Buffer.from('vwcf-jwt'), createPublicKey(privKey), sig), true);

    // 2. Update deploy (idempotent: 0 re-migrations, 0 asset uploads, no DO migration resent, RSA_KEY preserved;
    //    also verify ENABLE_OBSERVABILITY with surrounding whitespace opts in)
    const prevSqlCount = db.sqlLog.length;
    r = await runCli(['update', '--bundle', fixture.archivePath, '--yes'], { ...env, ENABLE_OBSERVABILITY: '  true  ' });
    assert.equal(r.status, 0, `${label} update failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.workers.get('vwcf').metadata.migrations, undefined, 'Should omit DO migrations after v1');
    assert.deepEqual(mock.state.workers.get('vwcf').metadata.observability, { enabled: true }, 'ENABLE_OBSERVABILITY=true must enable observability');
    assert.equal(mock.state.workers.get('vwcf').secrets.get('RSA_KEY'), rsaPem, 'RSA_KEY must be kept on update');
    // Only CREATE TABLE IF NOT EXISTS + SELECT name + idempotent d1-indexes.sql ran (3 queries), no INSERTs
    assert.equal(db.sqlLog.length, prevSqlCount + 3);
    assert.ok(db.sqlLog.at(-1).includes('idx_vwcf_users_name'), 'update must re-apply idempotent d1-indexes.sql');

    // 3. Config vars & secrets (PATCH /settings preserves all other bindings via inherit)
    r = await runCli(['config', 'set', 'SIGNUPS_ALLOWED=false', 'ICON_SERVICE=duckduckgo'], env);
    assert.equal(r.status, 0, `${label} config set failed:\n${r.stdout}\n${r.stderr}`);
    const bindingsAfterSet = mock.state.workers.get('vwcf').bindings;
    assert.ok(bindingsAfterSet.some((b) => b.type === 'd1' && b.name === 'DB'), 'DB binding must survive PATCH');
    assert.ok(bindingsAfterSet.some((b) => b.type === 'plain_text' && b.name === 'SIGNUPS_ALLOWED' && b.text === 'false'));
    assert.ok(bindingsAfterSet.some((b) => b.type === 'plain_text' && b.name === 'ICON_SERVICE' && b.text === 'duckduckgo'));
    assert.equal(mock.state.workers.get('vwcf').secrets.get('RSA_KEY'), rsaPem, 'RSA_KEY must survive PATCH');

    r = await runCli(['config', 'unset', 'ICON_SERVICE'], env);
    assert.equal(r.status, 0, `${label} config unset failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'ICON_SERVICE'), false);
    assert.equal(mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'SIGNUPS_ALLOWED'), true);

    r = await runCli(['config', 'set-secret', 'ADMIN_TOKEN', '--generate'], env);
    assert.equal(r.status, 0, `${label} set-secret failed:\n${r.stdout}\n${r.stderr}`);
    assert.ok(mock.state.workers.get('vwcf').secrets.get('ADMIN_TOKEN')?.length >= 60);

    r = await runCli(['config', 'unset-secret', 'ADMIN_TOKEN'], env);
    assert.equal(r.status, 0, `${label} unset-secret failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.workers.get('vwcf').secrets.has('ADMIN_TOKEN'), false);

    // 4. Optional bindings: R2 & Email Service (+ preservation across update!)
    r = await runCli(['bindings', 'r2', 'enable', 'my-vwcf-r2'], env);
    assert.equal(r.status, 0, `${label} bindings r2 enable failed:\n${r.stdout}\n${r.stderr}`);
    assert.ok(mock.state.r2s.has('my-vwcf-r2'));
    assert.ok(mock.state.workers.get('vwcf').bindings.some((b) => b.type === 'r2_bucket' && b.bucket_name === 'my-vwcf-r2'));

    r = await runCli(['bindings', 'email', 'enable'], env);
    assert.equal(r.status, 0, `${label} bindings email enable failed:\n${r.stdout}\n${r.stderr}`);
    assert.ok(mock.state.workers.get('vwcf').bindings.some((b) => b.type === 'send_email' && b.name === 'EMAIL'));

    // Update without --r2/--email flags must preserve existing R2 & Email bindings (and default observability back to false)
    r = await runCli(['update', '--bundle', fixture.archivePath, '--yes'], env);
    assert.equal(r.status, 0, `${label} update after bindings failed:\n${r.stdout}\n${r.stderr}`);
    assert.ok(mock.state.workers.get('vwcf').bindings.some((b) => b.type === 'r2_bucket' && b.bucket_name === 'my-vwcf-r2'));
    assert.ok(mock.state.workers.get('vwcf').bindings.some((b) => b.type === 'send_email' && b.name === 'EMAIL'));
    assert.deepEqual(mock.state.workers.get('vwcf').metadata.observability, { enabled: false });

    r = await runCli(['bindings', 'r2', 'disable'], env);
    assert.equal(r.status, 0);
    r = await runCli(['bindings', 'email', 'disable'], env);
    assert.equal(r.status, 0);
    assert.equal(mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'STORAGE'), false);
    assert.equal(mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'EMAIL'), false);

    // 5. Custom domains: rollback newly attached domain if DOMAIN settings PATCH fails, then succeed
    mock.state.failNextSettingsPatch = true;
    r = await runCli(['domain', 'add', 'rollback.example.com'], env);
    assert.notEqual(r.status, 0, `${label} domain add must fail if DOMAIN PATCH fails`);
    assert.equal(mock.state.domains.size, 0, 'Newly attached domain should be rolled back on DOMAIN PATCH failure');

    r = await runCli(['domain', 'add', 'vault.example.com'], env);
    assert.equal(r.status, 0, `${label} domain add failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.domains.size, 1);
    const [dom] = mock.state.domains.values();
    assert.equal(dom.hostname, 'vault.example.com');
    assert.equal(dom.zone_id, 'zone_example');
    assert.ok(mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'DOMAIN' && b.text === 'https://vault.example.com'));
    assert.equal(
      mock.state.workers.get('vwcf').subdomainEnabled,
      false,
      'workers.dev subdomain must be disabled when a non-workers.dev custom domain is attached',
    );

    // Re-deploy while custom domain is attached must keep workers.dev disabled (even if re-enabled externally)
    mock.state.workers.get('vwcf').subdomainEnabled = true;
    r = await runCli(['update', '--bundle', fixture.archivePath, '--yes'], env);
    assert.equal(r.status, 0, `${label} update with custom domain failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(
      mock.state.workers.get('vwcf').subdomainEnabled,
      false,
      'update must disable workers.dev subdomain when a non-workers.dev custom domain is attached',
    );

    r = await runCli(['domain', 'list'], env);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /vault\.example\.com/);

    // 6. Status
    r = await runCli(['status'], env);
    assert.equal(r.status, 0, `${label} status failed:\n${r.stdout}\n${r.stderr}`);
    assert.match(r.stdout, /vault\.example\.com/);
    assert.match(r.stdout, /workers\.dev:\s+disabled/);
    assert.doesNotMatch(r.stdout, /https:\/\/vwcf\.[^.\s]+\.workers\.dev/);
    assert.match(r.stdout, /2 applied/);

    r = await runCli(['domain', 'remove', 'vault.example.com'], env);
    assert.equal(r.status, 0);
    assert.equal(mock.state.domains.size, 0);
    assert.equal(
      mock.state.workers.get('vwcf').bindings.some((b) => b.name === 'DOMAIN'),
      false,
      'DOMAIN binding should be cleared when matching custom domain is removed',
    );
    assert.equal(
      mock.state.workers.get('vwcf').subdomainEnabled,
      true,
      'workers.dev subdomain must be re-enabled when last non-workers.dev custom domain is removed',
    );

    // 7. Backup (D1 export polling)
    const backupOut = join(cfgHome, 'backup.sql');
    r = await runCli(['backup', '--output', backupOut, '--yes'], env);
    assert.equal(r.status, 0, `${label} backup failed:\n${r.stdout}\n${r.stderr}`);
    assert.match(readFileSync(backupOut, 'utf8'), /vwcf test SQL export/);

    // 8. Single-asset upload mode check
    mock.state.uploadedAssets.clear();
    mock.state.singleAssetMode = true;
    r = await runCli(['update', '--bundle', fixture.archivePath, '--yes'], env);
    assert.equal(r.status, 0, `${label} single-asset upload failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.uploadedAssets.size, 3);
    assert.equal(mock.state.uploadedAssets.get(htmlHash).contentType, 'text/html; charset=utf-8');

    // 9. Remove: abort without deleting D1 if Worker DELETE fails, then succeed on retry
    mock.state.failWorkerDelete = true;
    r = await runCli(['remove', '--delete-db', '--yes'], env);
    assert.notEqual(r.status, 0, `${label} remove must fail if Worker DELETE fails`);
    assert.equal(mock.state.workers.size, 1, 'Worker should remain after failed DELETE');
    assert.equal(mock.state.d1s.size, 1, 'D1 must NOT be deleted when Worker DELETE fails');
    mock.state.failWorkerDelete = false;

    r = await runCli(['remove', '--delete-db', '--yes'], env);
    assert.equal(r.status, 0, `${label} remove failed:\n${r.stdout}\n${r.stderr}`);
    assert.equal(mock.state.workers.size, 0);
    assert.equal(mock.state.d1s.size, 0);

    // 10. Reject remote release missing .sha256 asset
    mock.state.omitSha256Asset = true;
    r = await runCli(['deploy', '--yes'], env);
    assert.notEqual(r.status, 0, `${label} must refuse remote release without .sha256`);
    assert.match(r.stdout + r.stderr, /sha256/i);
    mock.state.omitSha256Asset = false;

    // 11. Reject inactive/expired token even when CLOUDFLARE_ACCOUNT_ID is preset
    mock.state.tokenStatus = 'expired';
    r = await runCli(['status'], { ...env, CLOUDFLARE_ACCOUNT_ID: mock.state.accountId });
    assert.notEqual(r.status, 0, `${label} must reject expired token`);
    assert.match(r.stdout + r.stderr, /expired/i);

    // 12. Accept scoped token where /user/tokens/verify returns 403 but /accounts succeeds
    mock.state.tokenStatus = 'active';
    mock.state.verifyHttpStatus = 403;
    r = await runCli(['status'], env);
    assert.equal(r.status, 0, `${label} must accept scoped token with 403 verify:\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);
    mock.state.verifyHttpStatus = null;

    // 13. Reject invalid Worker names and Account IDs before calling Cloudflare API
    r = await runCli(['status', '--worker', '../../d1/database/abc'], env);
    assert.notEqual(r.status, 0, `${label} must reject path-traversal worker name`);
    assert.match(r.stdout + r.stderr, /invalid worker name/i);

    r = await runCli(['status'], { ...env, CLOUDFLARE_ACCOUNT_ID: '../other/account' });
    assert.notEqual(r.status, 0, `${label} must reject path-traversal account ID`);
    assert.match(r.stdout + r.stderr, /invalid cloudflare account id/i);

    // 14. Reject invalid --version and malicious tar archives (path traversal & symlinks)
    r = await runCli(['deploy', '--version', '../evil', '--yes'], env);
    assert.notEqual(r.status, 0, `${label} must reject path-traversal --version`);
    assert.match(r.stdout + r.stderr, /invalid release version/i);

    const traversalArchive = join(cfgHome, 'traversal.tar.gz');
    createMaliciousTarGz(traversalArchive, 'vwcf/../escaped.txt');
    r = await runCli(['deploy', '--bundle', traversalArchive, '--yes'], env);
    assert.notEqual(r.status, 0, `${label} must reject tar archive with .. path traversal`);
    assert.match(r.stdout + r.stderr, /path traversal|unsafe|outside/i);

    const symlinkArchive = join(cfgHome, 'symlink.tar.gz');
    createMaliciousTarGz(symlinkArchive, 'vwcf/evil-link', { typeflag: '2', linkname: '/etc/passwd' });
    r = await runCli(['deploy', '--bundle', symlinkArchive, '--yes'], env);
    assert.notEqual(r.status, 0, `${label} must reject tar archive containing symlinks`);
    assert.match(r.stdout + r.stderr, /unsupported entry type/i);
  } finally {
    await mock.close();
  }
}

async function runStampedVersionTest(label, runStampedCli, fixture) {
  const mock = await startMockServer(fixture);
  const cfgHome = mkdtempSync(join(WORK_DIR, `home-stamped-${label.replace(/[^a-z0-9]/gi, '_')}-`));
  const env = {
    CLOUDFLARE_API_TOKEN: 'cf-test-token-123',
    VWCF_CF_API_BASE: mock.cfApiBase,
    VWCF_GITHUB_API_BASE: mock.ghApiBase,
    NO_COLOR: '1',
    XDG_CONFIG_HOME: cfgHome,
    APPDATA: cfgHome,
  };
  try {
    // Release-stamped script: `deploy` must fetch its pinned tag, while `update` fetches `latest`
    let r = await runStampedCli(['deploy', '--yes'], env);
    assert.equal(r.status, 0, `${label} stamped deploy failed:\n${r.stdout}\n${r.stderr}`);
    r = await runStampedCli(['update', '--yes'], env);
    assert.equal(r.status, 0, `${label} stamped update failed:\n${r.stdout}\n${r.stderr}`);
    assert.deepEqual(mock.state.releaseRequests, [
      '/gh/repos/vwcf/vwcf/releases/tags/v0.1.0-test',
      '/gh/repos/vwcf/vwcf/releases/latest',
    ]);
  } finally {
    await mock.close();
  }
}

const fixture = createTestBundle();

// --- Test 3: Windows PowerShell (PS 5.1 & PS 7) ---

if (process.platform === 'win32') {
  const availablePsBins = [];
  for (const psBin of ['powershell.exe', 'pwsh']) {
    const probe = spawnSync(psBin, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()'], { encoding: 'utf8' });
    if (probe.status !== 0) continue;
    availablePsBins.push(psBin);

    test(`deploy.ps1 full lifecycle (${psBin} ${probe.stdout.trim()})`, async () => {
      await runCliLifecycleTest(
        psBin,
        (args, extraEnv) =>
          spawnAsync(psBin, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', join(ROOT, 'scripts', 'deploy.ps1'), ...args], {
            cwd: ROOT,
            env: { ...process.env, ...extraEnv },
          }),
        fixture,
      );
    });

    test(`deploy.ps1 launches TUI via Invoke-Expression (${psBin})`, async () => {
      const mock = await startMockServer(fixture);
      const cfgHome = mkdtempSync(join(WORK_DIR, `home-iex-${psBin.replace(/[^a-z0-9]/gi, '_')}-`));
      try {
        const scriptPath = join(ROOT, 'scripts', 'deploy.ps1').replaceAll("'", "''");
        const cmd = `$code = [IO.File]::ReadAllText('${scriptPath}', [Text.UTF8Encoding]::new($false)); Invoke-Expression $code`;
        const r = await spawnAsync(psBin, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', cmd], {
          cwd: ROOT,
          input: '0\n',
          env: {
            ...process.env,
            CLOUDFLARE_API_TOKEN: 'cf-test-token-123',
            VWCF_CF_API_BASE: mock.cfApiBase,
            VWCF_GITHUB_API_BASE: mock.ghApiBase,
            NO_COLOR: '1',
            APPDATA: cfgHome,
          },
        });
        assert.equal(r.status, 0, `${psBin} Invoke-Expression failed:\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);
        assert.match(r.stdout, /vwcf - Vaultwarden on Cloudflare Workers/);
      } finally {
        await mock.close();
      }
    });
  }

  if (availablePsBins.length > 0) {
    const stampedPsBin = availablePsBins.includes('pwsh') ? 'pwsh' : availablePsBins[0];
    test(`release-stamped deploy.ps1 pins deploy to release tag and update to latest (${stampedPsBin})`, async () => {
      const stampedPath = join(WORK_DIR, 'stamped-deploy.ps1');
      const src = readFileSync(join(ROOT, 'scripts', 'deploy.ps1'), 'utf8');
      writeFileSync(stampedPath, src.replace("$script:DefaultVersion = ''", "$script:DefaultVersion = 'v0.1.0-test'"), 'utf8');
      await runStampedVersionTest(
        'deploy.ps1-stamped',
        (args, extraEnv) =>
          spawnAsync(stampedPsBin, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', stampedPath, ...args], {
            cwd: ROOT,
            env: { ...process.env, ...extraEnv },
          }),
        fixture,
      );
    });
  }
}

// --- Test 4: POSIX shell vwcf.sh (across all available JSON backends: python3, perl, jq) ---

function findShBinary() {
  if (process.platform !== 'win32') return '/bin/sh';
  for (const candidate of ['C:\\Program Files\\Git\\bin\\sh.exe', 'C:\\Program Files\\Git\\usr\\bin\\sh.exe']) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

const shBin = findShBinary();
if (shBin) {
  const shEnvBase = process.platform === 'win32'
    ? { PATH: `C:\\Program Files\\Git\\usr\\bin;C:\\Program Files\\Git\\bin;${process.env.PATH}` }
    : {};

  test('deploy.sh passes POSIX sh -n syntax check', () => {
    const res = spawnSync(shBin, ['-n', join(ROOT, 'scripts', 'deploy.sh')], { encoding: 'utf8', env: { ...process.env, ...shEnvBase } });
    assert.equal(res.status, 0, res.stderr);
  });

  const backends = [
    ['perl', 'command -v perl >/dev/null 2>&1 && perl -MJSON::PP -e 1 >/dev/null 2>&1'],
    ['jq', 'command -v jq >/dev/null 2>&1 && printf "{}" | jq -e . >/dev/null 2>&1'],
    ...(process.platform === 'win32'
      ? []
      : [['python3', 'command -v python3 >/dev/null 2>&1 && python3 -c "import json" >/dev/null 2>&1']]),
  ];

  for (const [backend, checkCmd] of backends) {
    const avail = spawnSync(shBin, ['-c', checkCmd], { encoding: 'utf8', timeout: 5000, env: { ...process.env, ...shEnvBase } });
    if (avail.status !== 0) continue;

    test(`deploy.sh full lifecycle (backend=${backend})`, async () => {
      await runCliLifecycleTest(
        `deploy.sh-${backend}`,
        (args, extraEnv) =>
          spawnAsync(shBin, [join(ROOT, 'scripts', 'deploy.sh'), ...args], {
            cwd: ROOT,
            env: { ...process.env, ...shEnvBase, ...extraEnv, VWCF_JSON_BACKEND: backend },
          }),
        fixture,
      );
    });
  }

  const stampedBackend = backends.find(
    ([, checkCmd]) => spawnSync(shBin, ['-c', checkCmd], { encoding: 'utf8', timeout: 5000, env: { ...process.env, ...shEnvBase } }).status === 0,
  )?.[0];
  if (stampedBackend) {
    test(`release-stamped deploy.sh pins deploy to release tag and update to latest (backend=${stampedBackend})`, async () => {
      const stampedPath = join(WORK_DIR, 'stamped-deploy.sh');
      const src = readFileSync(join(ROOT, 'scripts', 'deploy.sh'), 'utf8');
      writeFileSync(stampedPath, src.replace(/^VWCF_DEFAULT_VERSION=""/m, 'VWCF_DEFAULT_VERSION="v0.1.0-test"'), 'utf8');
      await runStampedVersionTest(
        'deploy.sh-stamped',
        (args, extraEnv) =>
          spawnAsync(shBin, [stampedPath, ...args], {
            cwd: ROOT,
            env: { ...process.env, ...shEnvBase, ...extraEnv, VWCF_JSON_BACKEND: stampedBackend },
          }),
        fixture,
      );
    });
  }
}
