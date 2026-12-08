// End-to-end test with the official Bitwarden CLI.
//
//   pnpm test:e2e                                              starts a local Worker over HTTPS
//   VWCF_URL=https://vwcf.example.workers.dev pnpm test:e2e     tests a deployed one
//
// Registers a new user through the API (with the same client-side cryptography as the
// Bitwarden clients), logs in and refreshes the token, then uses the Bitwarden CLI to log
// in, create, edit and delete a folder and an item, and checks that they decrypt.
// The Bitwarden CLI only connects to HTTPS servers, so the local Worker gets a
// self-signed certificate (made with `openssl`).

import assert from 'node:assert/strict';
import { execFileSync, execSync, spawn } from 'node:child_process';
import {
  createCipheriv,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BASE_URL = process.env.VWCF_URL?.replace(/\/$/, '');
const LOCAL_PORT = 8788;
const CLI_VERSION = process.env.BW_CLI_VERSION ?? '2026.11.1';
const KDF_ITERATIONS = 600_000;

const email = `e2e-${randomUUID()}@example.com`;
const password = `Password-${randomUUID()}`;

async function api(path, { method, form, json, token, headers = {} } = {}) {
  const init = { method: method ?? (form || json ? 'POST' : 'GET'), headers: { ...headers } };
  if (token) init.headers.authorization = `Bearer ${token}`;
  if (form) {
    init.body = new URLSearchParams(form);
  } else if (json) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(json);
  }
  const res = await fetch(`${BASE_URL}${path}`, init);
  const text = await res.text();
  if (!res.ok) throw new Error(`${init.method} ${path}: HTTP ${res.status} ${text}`);
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// Bitwarden's type 2 EncString: AES-256-CBC with an HMAC-SHA256
function encString(data, encKey, macKey) {
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', encKey, iv);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const mac = createHmac('sha256', macKey).update(Buffer.concat([iv, ct])).digest();
  return `2.${iv.toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}`;
}

function step(name) {
  console.log(`- ${name}`);
}

async function register() {
  step(`register ${email}`);
  const masterKey = pbkdf2Sync(password, email, KDF_ITERATIONS, 32, 'sha256');
  const masterPasswordHash = pbkdf2Sync(masterKey, password, 1, 32, 'sha256').toString('base64');
  // HKDF-Expand only, with the master key as the pseudorandom key. 32 bytes are one block.
  const expand = (info) => createHmac('sha256', masterKey).update(`${info}`).digest();
  const stretched = { enc: expand('enc'), mac: expand('mac') };

  const userKey = randomBytes(64);
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  const token = await api('/identity/accounts/register/send-verification-email', { json: { email, name: 'E2E' } });
  assert.equal(typeof token, 'string');

  await api('/identity/accounts/register/finish', {
    json: {
      email,
      emailVerificationToken: token,
      masterPasswordHash,
      masterPasswordHint: null,
      userSymmetricKey: encString(userKey, stretched.enc, stretched.mac),
      userAsymmetricKeys: {
        publicKey: publicKey.toString('base64'),
        encryptedPrivateKey: encString(privateKey, userKey.subarray(0, 32), userKey.subarray(32)),
      },
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
    },
  });

  const prelogin = await api('/identity/accounts/prelogin', { json: { email } });
  assert.equal(prelogin.kdfIterations, KDF_ITERATIONS);
  return masterPasswordHash;
}

async function tokens(masterPasswordHash) {
  step('log in and refresh the token');
  const login = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'e2e',
    },
  });
  assert.ok(login.access_token && login.refresh_token && login.Key);

  const sync = await api('/api/sync', { token: login.access_token });
  assert.equal(sync.profile.email, email);

  const refreshed = await api('/identity/connect/token', {
    form: { grant_type: 'refresh_token', client_id: 'web', refresh_token: login.refresh_token },
  });
  const profile = await api('/api/accounts/profile', { token: refreshed.access_token });
  assert.equal(profile.email, email);

  const pendingAuth = await api('/api/auth-requests/pending', { token: refreshed.access_token });
  assert.deepEqual(pendingAuth.data, []);
  assert.equal(pendingAuth.object, 'list');

  step('bulk move, archive, unarchive, trash, restore and delete');
  const folder = await api('/api/folders', { token: refreshed.access_token, json: { name: '2.bulk-folder' } });
  const mkCipher = (name) =>
    api('/api/ciphers', {
      token: refreshed.access_token,
      json: {
        type: 2,
        name,
        notes: '2.notes',
        encryptedFor: profile.id,
        secureNote: { type: 0 },
      },
    });
  const [c1, c2] = [await mkCipher('2.bulk-1'), await mkCipher('2.bulk-2')];
  const ids = [c1.id, c2.id];

  await api('/api/ciphers/move', {
    method: 'PUT',
    token: refreshed.access_token,
    json: { folderId: folder.id, ids },
  });
  const archived = await api('/api/ciphers/archive', {
    method: 'PUT',
    token: refreshed.access_token,
    json: { ids },
  });
  assert.equal(archived.data.length, 2);
  assert.ok(archived.data.every((c) => c.folderId === folder.id && c.archivedDate));

  const unarchived = await api('/api/ciphers/unarchive', {
    method: 'PUT',
    token: refreshed.access_token,
    json: { ids },
  });
  assert.ok(unarchived.data.every((c) => c.archivedDate === null));

  const partial = await api(`/api/ciphers/${c1.id}/partial`, {
    method: 'PUT',
    token: refreshed.access_token,
    json: { folderId: null, favorite: true },
  });
  assert.equal(partial.folderId, null);
  assert.equal(partial.favorite, true);

  await api('/api/ciphers/delete', { method: 'PUT', token: refreshed.access_token, json: { ids } });
  const restored = await api('/api/ciphers/restore', { method: 'PUT', token: refreshed.access_token, json: { ids } });
  assert.equal(restored.data.length, 2);
  assert.ok(restored.data.every((c) => c.deletedDate === null));

  await api('/api/ciphers', { method: 'DELETE', token: refreshed.access_token, json: { ids } });
  await api(`/api/folders/${folder.id}`, { method: 'DELETE', token: refreshed.access_token });
  const afterBulk = await api('/api/sync', { token: refreshed.access_token });
  assert.equal(afterBulk.ciphers.length, 0);
  assert.equal(afterBulk.folders.length, 0);
}

// Installs the Bitwarden CLI once, into .cache/
function bitwardenCli() {
  const dir = join(ROOT, '.cache', `bitwarden-cli-${CLI_VERSION}`);
  const bwJs = join(dir, 'node_modules', '@bitwarden', 'cli', 'build', 'bw.js');
  if (!existsSync(bwJs)) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ private: true, dependencies: { '@bitwarden/cli': CLI_VERSION } }));
    // core-js only prints a message after installing
    writeFileSync(join(dir, 'pnpm-workspace.yaml'), 'allowBuilds:\n  core-js: false\n');
    execSync('pnpm install --silent', { cwd: dir, stdio: 'inherit' });
  }

  const appData = mkdtempSync(join(tmpdir(), 'vwcf-e2e-bw-'));
  const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: appData, NODE_NO_WARNINGS: '1' };
  if (new URL(BASE_URL).hostname === 'localhost') {
    for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) delete env[name];
  }
  const bw = (args) =>
    execFileSync(process.execPath, [bwJs, ...args], { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'inherit'] }).trim();
  return { bw, cleanup: () => rmSync(appData, { recursive: true, force: true }) };
}

function cli() {
  const { bw, cleanup } = bitwardenCli();
  try {
    step(`Bitwarden CLI ${CLI_VERSION}: log in`);
    bw(['config', 'server', BASE_URL]);
    const session = bw(['login', email, password, '--raw']);
    const s = ['--session', session];
    const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64');

    step('Bitwarden CLI: create a folder and an item');
    const folder = JSON.parse(bw(['create', 'folder', encode({ name: 'E2E folder' }), ...s]));
    const item = JSON.parse(
      bw([
        'create',
        'item',
        encode({
          type: 1,
          name: 'E2E item',
          folderId: folder.id,
          notes: 'Secret notes',
          favorite: true,
          login: { username: 'user', password: 'hunter2', uris: [{ uri: 'https://example.com' }] },
        }),
        ...s,
      ]),
    );

    step('Bitwarden CLI: sync and read them back');
    bw(['sync', '--force', ...s]);
    const items = JSON.parse(bw(['list', 'items', ...s]));
    assert.equal(items.length, 1);
    assert.equal(items[0].name, 'E2E item');
    assert.equal(items[0].login.password, 'hunter2');
    assert.equal(items[0].folderId, folder.id);
    assert.equal(items[0].favorite, true);
    const folders = JSON.parse(bw(['list', 'folders', ...s]));
    assert.ok(folders.some((f) => f.id === folder.id && f.name === 'E2E folder'));

    step('Bitwarden CLI: edit, trash, restore and delete the item');
    bw(['edit', 'item', item.id, encode({ ...item, name: 'E2E item renamed' }), ...s]);
    assert.equal(JSON.parse(bw(['get', 'item', item.id, ...s])).name, 'E2E item renamed');
    bw(['delete', 'item', item.id, ...s]);
    bw(['restore', 'item', item.id, ...s]);
    bw(['delete', 'item', item.id, '--permanent', ...s]);
    bw(['delete', 'folder', folder.id, ...s]);
    bw(['sync', '--force', ...s]);
    assert.equal(JSON.parse(bw(['list', 'items', ...s])).length, 0);
    assert.equal(JSON.parse(bw(['list', 'folders', ...s])).filter((f) => f.id).length, 0);
  } finally {
    cleanup();
  }
}

// Runs the checks in a child process against a local Worker, which trusts its certificate.
async function testLocalWorker() {
  const dir = mkdtempSync(join(tmpdir(), 'vwcf-e2e-'));
  const key = join(dir, 'key.pem');
  const cert = join(dir, 'cert.pem');
  const state = join(dir, 'state');
  const vars = join(dir, '.env');
  const wranglerJs = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  let worker;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
    writeFileSync(vars, `RSA_KEY=${JSON.stringify(privateKey)}
`);

    console.log('Starting a local Worker');
    execFileSync(process.execPath, [wranglerJs, 'd1', 'migrations', 'apply', 'DB', '--local', '--persist-to', state], {
      cwd: ROOT,
      env: { ...process.env, CI: 'true' },
      stdio: 'ignore',
    });
    worker = spawn(
      process.execPath,
      [wranglerJs, 'dev', '--port', String(LOCAL_PORT), '--ip', '127.0.0.1', '--persist-to', state, '--env-file', vars,
        '--local-protocol', 'https', '--https-key-path', key, '--https-cert-path', cert],
      { cwd: ROOT, env: { ...process.env, CI: 'true' }, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    await new Promise((resolve, reject) => {
      let output = '';
      const onData = (data) => {
        output += data;
        if (output.includes('Ready on')) resolve();
      };
      worker.stdout.on('data', onData);
      worker.stderr.on('data', onData);
      worker.on('exit', (code) => reject(new Error(`wrangler dev exited with ${code}:
${output}`)));
    });

    const env = { ...process.env, VWCF_URL: `https://localhost:${LOCAL_PORT}`, NODE_EXTRA_CA_CERTS: cert };
    execFileSync(process.execPath, [fileURLToPath(import.meta.url)], { env, stdio: 'inherit' });
  } finally {
    // wrangler runs workerd in a child process, stop both
    if (worker && process.platform === 'win32') execFileSync('taskkill', ['/pid', String(worker.pid), '/t', '/f'], { stdio: 'ignore' });
    else worker?.kill();
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
  }
}

if (BASE_URL) {
  console.log(`Testing ${BASE_URL}`);
  const masterPasswordHash = await register();
  await tokens(masterPasswordHash);
  cli();
  console.log('All checks passed');
} else {
  await testLocalWorker();
}
