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
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BASE_URL = process.env.VWCF_URL?.replace(/\/$/, '');
const PUSH_MOCK_URL = process.env.VWCF_PUSH_MOCK_URL?.replace(/\/$/, '');
const PUSH_INSTALL_ID = 'e2e-install-id';
const PUSH_INSTALL_KEY = 'e2e-install-key';
const LOCAL_PORT = 8788;
const CLI_VERSION = process.env.BW_CLI_VERSION ?? '2026.11.1';
const KDF_ITERATIONS = 600_000;

const email = `e2e-${randomUUID()}@example.com`;
const password = `Password-${randomUUID()}`;

async function apiRaw(path, { method, form, json, token, headers = {} } = {}) {
  const init = {
    method: method ?? (form || json ? 'POST' : 'GET'),
    headers: { connection: 'close', ...headers },
  };
  if (token) init.headers.authorization = `Bearer ${token}`;
  if (form) {
    init.body = new URLSearchParams(form);
  } else if (json) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(json);
  }
  const res = await fetch(`${BASE_URL}${path}`, init);
  const text = await res.text();
  return { status: res.status, ok: res.ok, text };
}

async function api(path, opts = {}) {
  const { status, ok, text } = await apiRaw(path, opts);
  if (!ok) throw new Error(`${opts.method ?? (opts.form || opts.json ? 'POST' : 'GET')} ${path}: HTTP ${status} ${text}`);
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
  return { masterPasswordHash, publicKey: publicKey.toString('base64') };
}

async function tokens(masterPasswordHash) {
  step('log in and refresh the token');
  const deviceIdentifier = randomUUID();
  const login = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier,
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

  const cfg = await api('/api/config');
  assert.equal(cfg.server.name, 'vwcf');
  assert.equal(cfg.settings.suppressOnboardingInterstitials, true);

  for (const path of ['/api/two-factor', '/api/emergency-access/trusted', '/api/emergency-access/granted']) {
    const list = await api(path, { token: refreshed.access_token });
    assert.deepEqual(list.data, []);
    assert.equal(list.object, 'list');
  }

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

  await liveSync(refreshed.access_token, profile.id, deviceIdentifier);
  if (PUSH_MOCK_URL) {
    await pushRelay(masterPasswordHash, profile.id, refreshed.access_token, deviceIdentifier);
  }
}

async function mockPush(path, opts = {}) {
  const res = await fetch(`${PUSH_MOCK_URL}${path}`, {
    method: opts.method ?? (opts.json ? 'POST' : 'GET'),
    headers: { connection: 'close', ...(opts.json ? { 'content-type': 'application/json' } : {}) },
    body: opts.json ? JSON.stringify(opts.json) : undefined,
  });
  if (!res.ok) throw new Error(`push mock ${path}: HTTP ${res.status}`);
  return res.json();
}

async function waitForPushEvent(predicate, desc, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const state = await mockPush('/__mock/state');
    const match = state.events.find(predicate);
    if (match) return { match, state };
    await new Promise((r) => setTimeout(r, 50));
  }
  const state = await mockPush('/__mock/state');
  throw new Error(`Timed out waiting for push event (${desc}); seen=${JSON.stringify(state.events)}`);
}

async function pushRelay(masterPasswordHash, profileId, webToken, webDeviceId) {
  step('mobile push relay registration, sync notifications, token refresh and unregistration');

  // Non-push devices (web) must not trigger token fetches or relay requests.
  const initial = await mockPush('/__mock/state');
  assert.equal(initial.tokenRequests.length, 0);
  assert.equal(initial.events.length, 0);

  const mobileDeviceId = randomUUID();
  const mobileLogin = () =>
    api('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'mobile',
        deviceType: '0', // Android
        deviceIdentifier: mobileDeviceId,
        deviceName: 'e2e-android',
      },
    });

  // First login creates the device (is_new == true, no push_token yet) -> no relay call.
  // `Device::touch` advances `updated_at` past `created_at` even within the same millisecond.
  const firstLogin = await mobileLogin();
  const afterFirstLogin = await mockPush('/__mock/state');
  assert.equal(afterFirstLogin.events.length, 0);

  // A transient relay failure during token registration must roll back push_token in D1
  // (proven by clear-token emitting 0 /push/delete calls afterward).
  await mockPush('/__mock/fail-next', { json: { path: '/push/register', status: 503 } });
  const failedReg = await apiRaw(`/api/devices/identifier/${mobileDeviceId}/token`, {
    method: 'PUT',
    token: firstLogin.access_token,
    json: { pushToken: 'fcm-token-1' },
  });
  assert.equal(failedReg.status, 400);
  await api(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
  assert.equal((await mockPush('/__mock/state')).events.length, 0, 'failed registration must roll back D1 push_token');

  // Retrying registration with the same token succeeds and calls /push/register.
  await api(`/api/devices/identifier/${mobileDeviceId}/token`, {
    method: 'PUT',
    token: firstLogin.access_token,
    json: { pushToken: 'fcm-token-1' },
  });
  const afterReg = await mockPush('/__mock/state');
  assert.equal(afterReg.tokenRequests.length, 1);
  assert.deepEqual(afterReg.tokenRequests[0], {
    grant_type: 'client_credentials',
    scope: 'api.push',
    client_id: `installation.${PUSH_INSTALL_ID}`,
    client_secret: PUSH_INSTALL_KEY,
  });
  assert.equal(afterReg.events.length, 1);
  assert.equal(afterReg.events[0].path, '/push/register');
  assert.equal(afterReg.events[0].body.pushToken, 'fcm-token-1');
  assert.equal(afterReg.events[0].body.userId, profileId);
  assert.equal(afterReg.events[0].body.type, 0);
  assert.equal(afterReg.events[0].body.identifier, mobileDeviceId);
  assert.equal(afterReg.events[0].body.installationId, PUSH_INSTALL_ID);
  const pushUuid = afterReg.events[0].body.deviceId;
  assert.ok(pushUuid);

  // Sending the same token again still re-registers with the relay (using the cached OAuth token)
  // so tokens stored while push was disabled or migrated from SQLite self-heal.
  await api(`/api/devices/identifier/${mobileDeviceId}/token`, {
    method: 'PUT',
    token: firstLogin.access_token,
    json: { pushToken: 'fcm-token-1' },
  });
  const afterSameToken = await mockPush('/__mock/state');
  assert.equal(afterSameToken.tokenRequests.length, 1, 'cached OAuth token should be reused');
  assert.equal(afterSameToken.events.length, 2);
  assert.equal(afterSameToken.events[1].path, '/push/register');
  assert.equal(afterSameToken.events[1].body.deviceId, pushUuid);

  // Re-logging in on an existing mobile device attempts /push/register (best-effort) and must still
  // succeed even when the push relay is experiencing an outage.
  await mockPush('/__mock/fail-next', { json: { path: '/push/register', status: 503 } });
  const secondLogin = await mobileLogin();
  assert.ok(secondLogin.access_token);
  const afterReLogin = await mockPush('/__mock/state');
  assert.equal(afterReLogin.tokenRequests.length, 1, 'cached OAuth token should still be reused');
  assert.equal(afterReLogin.pendingFailure, null, 're-login must have attempted /push/register');

  await mockPush('/__mock/reset', { method: 'POST' });

  // Hold the /push/send response open on the mock relay while creating a folder: the API call must
  // return HTTP 200 before the relay responds, proving non-blocking ctx.wait_until delivery.
  const token = secondLogin.access_token;
  await mockPush('/__mock/hold-next', { json: { path: '/push/send' } });
  let folder;
  try {
    folder = await api('/api/folders', { token, json: { name: '2.push-folder' } });
    const { match: folderCreate, state: heldState } = await waitForPushEvent(
      (e) => e.path === '/push/send' && e.body.type === 7 && e.body.payload?.id === folder.id,
      'SyncFolderCreate (non-blocking wait_until)',
    );
    assert.equal(heldState.heldCount, 1, 'API returned before push relay responded');
    assert.equal(folderCreate.body.userId, profileId);
    assert.equal(folderCreate.body.deviceId, pushUuid);
    assert.equal(folderCreate.body.identifier, mobileDeviceId);
  } finally {
    await mockPush('/__mock/release-held', { method: 'POST' });
  }

  const cipher = await api('/api/ciphers', {
    token,
    json: {
      type: 2,
      name: '2.push-cipher',
      notes: '2.push-notes',
      folderId: folder.id,
      encryptedFor: profileId,
      secureNote: { type: 0 },
    },
  });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 1 && e.body.payload?.id === cipher.id,
    'SyncCipherCreate',
  );

  await api(`/api/ciphers/${cipher.id}`, {
    method: 'PUT',
    token,
    json: {
      type: 2,
      name: '2.push-cipher-updated',
      notes: '2.push-notes',
      folderId: folder.id,
      encryptedFor: profileId,
      secureNote: { type: 0 },
    },
  });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 0 && e.body.payload?.id === cipher.id,
    'SyncCipherUpdate',
  );

  // Bulk cipher operation emits SyncCiphers (type 4).
  await api('/api/ciphers/archive', {
    method: 'PUT',
    token,
    json: { ids: [cipher.id] },
  });
  const { match: bulkPush } = await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 4 && e.body.payload?.userId === profileId,
    'SyncCiphers on bulk archive',
  );
  assert.equal(bulkPush.body.deviceId, pushUuid);

  await api(`/api/ciphers/${cipher.id}`, { method: 'DELETE', token });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 2 && e.body.payload?.id === cipher.id,
    'SyncLoginDelete',
  );

  await api(`/api/folders/${folder.id}`, { method: 'DELETE', token });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 3 && e.body.payload?.id === folder.id,
    'SyncFolderDelete',
  );

  // Rotate the mock relay's expected token to verify HTTP 401 triggers token refresh + retry.
  await mockPush('/__mock/rotate-token', { method: 'POST' });
  await api('/api/settings/domains', {
    token,
    json: { equivalentDomains: [['example.com', 'example.org']], excludedGlobalEquivalentDomains: [] },
  });
  const { match: settingsPush, state: afterRetry } = await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 10 && e.body.payload?.userId === profileId,
    'SyncSettings after 401 refresh',
  );
  assert.equal(settingsPush.body.deviceId, pushUuid);
  assert.equal(afterRetry.tokenRequests.length, 2, '401 should refresh the push auth token once');

  // Web-device mutation exercises the `known_has_push_device = false` background D1 check in wait_until.
  const webFolder = await api('/api/folders', { token: webToken, json: { name: '2.web-to-mobile-folder' } });
  const { match: webFolderCreate } = await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 7 && e.body.payload?.id === webFolder.id,
    'SyncFolderCreate from web device',
  );
  assert.equal(webFolderCreate.body.identifier, webDeviceId);
  await api(`/api/folders/${webFolder.id}`, { method: 'DELETE', token: webToken });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 3 && e.body.payload?.id === webFolder.id,
    'SyncFolderDelete from web device',
  );

  // Clearing the token unregisters from the push relay once and stops further push sends.
  await mockPush('/__mock/reset', { method: 'POST' });
  await api(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
  const afterClear = await mockPush('/__mock/state');
  assert.equal(afterClear.events.length, 1);
  assert.equal(afterClear.events[0].path, '/push/delete');
  assert.deepEqual(afterClear.events[0].body, { id: pushUuid });

  // Second clear-token is a no-op on the relay.
  await api(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
  assert.equal((await mockPush('/__mock/state')).events.length, 1);

  // Even when /push/delete fails at the relay, clear-token must still clear push_token and
  // push_uuid in D1 (proven by a subsequent clear-token emitting 0 /push/delete calls and the
  // next registration receiving a fresh push_uuid).
  await mockPush('/__mock/reset', { method: 'POST' });
  await api(`/api/devices/identifier/${mobileDeviceId}/token`, {
    method: 'PUT',
    token,
    json: { pushToken: 'fcm-token-clear-fail' },
  });
  const clearFailPushUuid = (await mockPush('/__mock/state')).events.find(
    (e) => e.path === '/push/register' && e.body.pushToken === 'fcm-token-clear-fail',
  )?.body?.deviceId;
  assert.ok(clearFailPushUuid);
  assert.notEqual(clearFailPushUuid, pushUuid, 'clear-token rotates push_uuid');

  await mockPush('/__mock/reset', { method: 'POST' });
  await mockPush('/__mock/fail-next', { json: { path: '/push/delete', status: 503 } });
  const failedClear = await apiRaw(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
  assert.equal(failedClear.status, 400);
  await api(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
  assert.equal((await mockPush('/__mock/state')).events.length, 0, 'failed /push/delete must still clear D1 push_token');

  // Concurrent race test: hold /push/register open while clear-token runs; when /push/register
  // completes after clear-token, reconciliation must compensate with /push/delete so the cleared
  // device does not remain registered at the relay.
  await mockPush('/__mock/reset', { method: 'POST' });
  await mockPush('/__mock/hold-next', { json: { path: '/push/register' } });
  let racePushUuid;
  try {
    const regPromise = api(`/api/devices/identifier/${mobileDeviceId}/token`, {
      method: 'PUT',
      token,
      json: { pushToken: 'fcm-token-race' },
    });
    const { match: heldReg, state: raceHeld } = await waitForPushEvent(
      (e) => e.path === '/push/register' && e.body.pushToken === 'fcm-token-race',
      'held /push/register for concurrent clear-token test',
    );
    assert.equal(raceHeld.heldCount, 1);
    racePushUuid = heldReg.body.deviceId;
    assert.notEqual(
      racePushUuid,
      clearFailPushUuid,
      'failed clear-token must still clear push_uuid so the next registration gets a fresh ID',
    );

    // Run clear-token while PUT /token is still waiting on the relay.
    await api(`/api/devices/identifier/${mobileDeviceId}/clear-token`, { method: 'PUT' });
    // Release /push/register so PUT /token finishes AFTER clear-token.
    await mockPush('/__mock/release-held', { method: 'POST' });
    await regPromise;
  } finally {
    await mockPush('/__mock/release-held', { method: 'POST' });
  }
  const afterRace = await mockPush('/__mock/state');
  const raceDeletes = afterRace.events.filter((e) => e.path === '/push/delete' && e.body.id === racePushUuid);
  assert.ok(raceDeletes.length >= 2, 'both clear-token and post-register reconciliation must delete the stale push_uuid');

  // Mutations after clearing must not trigger /push/send.
  await mockPush('/__mock/reset', { method: 'POST' });
  const quietFolder = await api('/api/folders', { token, json: { name: '2.quiet-folder' } });
  await api(`/api/folders/${quietFolder.id}`, { method: 'DELETE', token });
  await new Promise((r) => setTimeout(r, 150));
  assert.equal((await mockPush('/__mock/state')).events.length, 0);
}

// Minimal decoder for SignalR length-prefixed MessagePack frames sent by /notifications/hub.
function decodeSignalRMsgPack(buf) {
  let len = 0;
  let shift = 0;
  let pos = 0;
  while (true) {
    const b = buf[pos++];
    len |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  assert.equal(buf.length - pos, len, 'varint length prefix matches payload');

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const readStr = (n) => {
    const s = Buffer.from(buf.subarray(pos, pos + n)).toString('utf8');
    pos += n;
    return s;
  };
  const read = () => {
    const b = buf[pos++];
    if (b <= 0x7f) return b;
    if ((b & 0xe0) === 0xe0) return b - 256;
    if ((b & 0xf0) === 0x80) return readMap(b & 0x0f);
    if ((b & 0xf0) === 0x90) return readArray(b & 0x0f);
    if ((b & 0xe0) === 0xa0) return readStr(b & 0x1f);
    switch (b) {
      case 0xc0: return null;
      case 0xc2: return false;
      case 0xc3: return true;
      case 0xcc: return buf[pos++];
      case 0xcd: { const v = view.getUint16(pos); pos += 2; return v; }
      case 0xce: { const v = view.getUint32(pos); pos += 4; return v; }
      case 0xd0: return view.getInt8(pos++);
      case 0xd1: { const v = view.getInt16(pos); pos += 2; return v; }
      case 0xd2: { const v = view.getInt32(pos); pos += 4; return v; }
      case 0xd7: { // fixext 8 (MessagePack timestamp 64)
        const type = view.getInt8(pos++);
        const data = buf.subarray(pos, pos + 8);
        pos += 8;
        return { extType: type, data: Buffer.from(data) };
      }
      case 0xd9: return readStr(buf[pos++]);
      case 0xda: { const n = view.getUint16(pos); pos += 2; return readStr(n); }
      case 0xdc: { const n = view.getUint16(pos); pos += 2; return readArray(n); }
      case 0xde: { const n = view.getUint16(pos); pos += 2; return readMap(n); }
      default: throw new Error(`Unsupported msgpack byte 0x${b.toString(16)} at ${pos - 1}`);
    }
  };
  const readArray = (n) => Array.from({ length: n }, () => read());
  const readMap = (n) => {
    const obj = {};
    for (let i = 0; i < n; i++) obj[read()] = read();
    return obj;
  };
  return read();
}

async function liveSync(token, profileId, deviceIdentifier) {
  step('live sync over WebSockets (/notifications/hub)');

  const noToken = await apiRaw('/notifications/hub');
  assert.equal(noToken.status, 401);
  const badToken = await apiRaw('/notifications/hub?access_token=invalid');
  assert.equal(badToken.status, 401);
  const noUpgrade = await apiRaw(`/notifications/hub?access_token=${encodeURIComponent(token)}`);
  assert.equal(noUpgrade.status, 426);
  const bearerNoUpgrade = await apiRaw('/notifications/hub', { token });
  assert.equal(bearerNoUpgrade.status, 426);

  const wsUrl = `${BASE_URL.replace(/^http/, 'ws')}/notifications/hub?access_token=${encodeURIComponent(token)}`;
  const ws = new WebSocket(wsUrl);
  ws.binaryType = 'arraybuffer';

  const queue = [];
  let waiter = null;
  ws.addEventListener('message', (ev) => {
    const bytes = ev.data instanceof ArrayBuffer
      ? new Uint8Array(ev.data)
      : Buffer.from(String(ev.data));
    if (waiter) {
      const resolve = waiter;
      waiter = null;
      resolve(bytes);
    } else {
      queue.push(bytes);
    }
  });

  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', (ev) => reject(ev.error ?? new Error('WebSocket error')), { once: true });
  });

  const nextFrame = (ms = 5000) => {
    if (queue.length > 0) return Promise.resolve(queue.shift());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        waiter = null;
        reject(new Error('Timed out waiting for WebSocket frame'));
      }, ms);
      waiter = (bytes) => {
        clearTimeout(timer);
        resolve(bytes);
      };
    });
  };

  try {
    // SignalR MessagePack handshake
    ws.send('{"protocol":"messagepack","version":1}\x1e');
    assert.deepEqual(Buffer.from(await nextFrame()), Buffer.from([0x7b, 0x7d, 0x1e]));

    // SignalR Ping echo
    const ping = Uint8Array.from([0x02, 0x91, 0x06]);
    ws.send(ping);
    assert.deepEqual(Buffer.from(await nextFrame()), Buffer.from(ping));

    const expectNotification = async (expectedType, expectedId) => {
      const msg = decodeSignalRMsgPack(await nextFrame());
      assert.equal(msg[0], 1);
      assert.equal(msg[3], 'ReceiveMessage');
      const arg = msg[4][0];
      assert.equal(arg.Type, expectedType);
      assert.equal(arg.Payload.Id, expectedId);
      assert.equal(arg.Payload.UserId, profileId);
      assert.equal(arg.ContextId, deviceIdentifier);
      assert.equal(arg.Payload.RevisionDate.extType, -1);
    };

    const folder = await api('/api/folders', { token, json: { name: '2.ws-folder' } });
    await expectNotification(7, folder.id); // SyncFolderCreate

    const cipher = await api('/api/ciphers', {
      token,
      json: {
        type: 2,
        name: '2.ws-cipher',
        notes: '2.ws-notes',
        folderId: folder.id,
        encryptedFor: profileId,
        secureNote: { type: 0 },
      },
    });
    await expectNotification(1, cipher.id); // SyncCipherCreate

    await api(`/api/ciphers/${cipher.id}`, {
      method: 'PUT',
      token,
      json: {
        type: 2,
        name: '2.ws-cipher-updated',
        notes: '2.ws-notes',
        folderId: folder.id,
        encryptedFor: profileId,
        secureNote: { type: 0 },
      },
    });
    await expectNotification(0, cipher.id); // SyncCipherUpdate

    await api(`/api/ciphers/${cipher.id}`, { method: 'DELETE', token });
    await expectNotification(2, cipher.id); // SyncLoginDelete

    await api(`/api/folders/${folder.id}`, { method: 'DELETE', token });
    await expectNotification(3, folder.id); // SyncFolderDelete
  } finally {
    const closed = new Promise((resolve) => ws.addEventListener('close', resolve, { once: true }));
    ws.close(1000, 'done');
    await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 1000))]);
  }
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

function startMockPushRelay() {
  let tokenSeq = 0;
  let activeToken = null;
  let nextFailure = null;
  let holdNextPath = null;
  const heldResponses = [];
  const tokenRequests = [];
  const events = [];

  const releaseAllHeld = () => {
    const count = heldResponses.length;
    while (heldResponses.length > 0) {
      heldResponses.shift()();
    }
    return count;
  };

  const readBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });

  const server = createServer(async (req, res) => {
    try {
      const raw = await readBody(req);
      const sendJson = (status, body) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      };

      if (req.method === 'GET' && req.url === '/__mock/state') {
        return sendJson(200, {
          tokenRequests,
          events,
          pendingFailure: nextFailure,
          heldCount: heldResponses.length,
        });
      }
      if (req.method === 'POST' && req.url === '/__mock/reset') {
        events.length = 0;
        nextFailure = null;
        holdNextPath = null;
        releaseAllHeld();
        return sendJson(200, { ok: true });
      }
      if (req.method === 'POST' && req.url === '/__mock/rotate-token') {
        activeToken = `invalidated-${++tokenSeq}`;
        return sendJson(200, { ok: true });
      }
      if (req.method === 'POST' && req.url === '/__mock/fail-next') {
        nextFailure = JSON.parse(raw);
        return sendJson(200, { ok: true });
      }
      if (req.method === 'POST' && req.url === '/__mock/hold-next') {
        holdNextPath = JSON.parse(raw).path;
        return sendJson(200, { ok: true });
      }
      if (req.method === 'POST' && req.url === '/__mock/release-held') {
        return sendJson(200, { released: releaseAllHeld() });
      }
      if (req.method === 'POST' && req.url === '/connect/token') {
        const form = Object.fromEntries(new URLSearchParams(raw));
        tokenRequests.push(form);
        if (
          form.grant_type !== 'client_credentials' ||
          form.scope !== 'api.push' ||
          form.client_id !== `installation.${PUSH_INSTALL_ID}` ||
          form.client_secret !== PUSH_INSTALL_KEY
        ) {
          return sendJson(400, { error: 'invalid_client' });
        }
        activeToken = `mock-push-token-${++tokenSeq}`;
        return sendJson(200, { access_token: activeToken, expires_in: 3600, token_type: 'Bearer' });
      }
      if (req.method === 'POST' && ['/push/register', '/push/delete', '/push/send'].includes(req.url)) {
        if (!activeToken || req.headers.authorization !== `Bearer ${activeToken}`) {
          return sendJson(401, { error: 'unauthorized' });
        }
        if (nextFailure && nextFailure.path === req.url) {
          const { status } = nextFailure;
          nextFailure = null;
          return sendJson(status, { error: 'injected_failure' });
        }
        events.push({ path: req.url, body: JSON.parse(raw) });
        if (holdNextPath === req.url) {
          holdNextPath = null;
          heldResponses.push(() => {
            if (!res.writableEnded) {
              res.writeHead(200);
              res.end();
            }
          });
          return;
        }
        res.writeHead(200);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => {
          releaseAllHeld();
          server.closeAllConnections?.();
          return new Promise((r) => server.close(r));
        },
      });
    });
  });
}

// Runs the checks in a child process against a local Worker, which trusts its certificate.
async function testLocalWorker() {
  const dir = mkdtempSync(join(tmpdir(), 'vwcf-e2e-'));
  const key = join(dir, 'key.pem');
  const cert = join(dir, 'cert.pem');
  const state = join(dir, 'state');
  const vars = join(dir, '.env');
  const wranglerJs = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const pushMock = await startMockPushRelay();
  let worker;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
    writeFileSync(
      vars,
      [
        `RSA_KEY=${JSON.stringify(privateKey)}`,
        'PUSH_ENABLED=true',
        `PUSH_INSTALLATION_ID=${PUSH_INSTALL_ID}`,
        `PUSH_INSTALLATION_KEY=${PUSH_INSTALL_KEY}`,
        `PUSH_RELAY_URI=${pushMock.url}`,
        `PUSH_IDENTITY_URI=${pushMock.url}`,
      ].join('\n') + '\n',
    );

    const localEnv = { ...process.env, CI: 'true', NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' };
    for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
      delete localEnv[name];
    }

    console.log('Starting a local Worker');
    execFileSync(process.execPath, [wranglerJs, 'd1', 'migrations', 'apply', 'DB', '--local', '--persist-to', state], {
      cwd: ROOT,
      env: localEnv,
      stdio: 'ignore',
    });
    worker = spawn(
      process.execPath,
      [wranglerJs, 'dev', '--port', String(LOCAL_PORT), '--ip', '127.0.0.1', '--persist-to', state, '--env-file', vars,
        '--local-protocol', 'https', '--https-key-path', key, '--https-cert-path', cert],
      { cwd: ROOT, env: localEnv, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let workerOutput = '';
    await new Promise((resolve, reject) => {
      const onData = (data) => {
        workerOutput += data;
        if (workerOutput.includes('Ready on')) resolve();
      };
      worker.stdout.on('data', onData);
      worker.stderr.on('data', onData);
      worker.on('exit', (code) => reject(new Error(`wrangler dev exited with ${code}:\n${workerOutput}`)));
    });

    const env = {
      ...process.env,
      VWCF_URL: `https://localhost:${LOCAL_PORT}`,
      VWCF_PUSH_MOCK_URL: pushMock.url,
      NODE_EXTRA_CA_CERTS: cert,
      NO_PROXY: '127.0.0.1,localhost',
      no_proxy: '127.0.0.1,localhost',
    };
    try {
      await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [fileURLToPath(import.meta.url)], { env, stdio: 'inherit' });
        child.on('error', reject);
        child.on('exit', (code, signal) => {
          if (code === 0) resolve();
          else reject(new Error(`e2e child exited with ${code ?? signal}`));
        });
      });
    } catch (err) {
      console.error('--- wrangler dev output ---\n' + workerOutput);
      throw err;
    }
  } finally {
    // wrangler runs workerd in a child process, stop both
    if (worker && process.platform === 'win32') execFileSync('taskkill', ['/pid', String(worker.pid), '/t', '/f'], { stdio: 'ignore' });
    else worker?.kill();
    await pushMock.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
  }
}

async function accountManagement(initialPasswordHash, publicKey) {
  const loginWith = async (pwdHash, { deviceIdentifier = randomUUID(), deviceType = '10', clientId = 'web' } = {}) => {
    const res = await api('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: pwdHash,
        scope: 'api offline_access',
        client_id: clientId,
        deviceType,
        deviceIdentifier,
        deviceName: 'e2e-acct',
      },
    });
    return { token: res.access_token, deviceIdentifier };
  };

  step('account profile avatar, public key, verify-password, API key and devices');
  let { token, deviceIdentifier } = await loginWith(initialPasswordHash);
  const profile = await api('/api/accounts/profile', { token });

  const badAvatar = await apiRaw('/api/accounts/avatar', { method: 'PUT', token, json: { avatarColor: '#123' } });
  assert.equal(badAvatar.status, 400);
  const avatarProfile = await api('/api/accounts/avatar', { method: 'PUT', token, json: { avatarColor: '#112233' } });
  assert.equal(avatarProfile.avatarColor, '#112233');
  const persistedProfile = await api('/api/accounts/profile', { token });
  assert.equal(persistedProfile.avatarColor, '#112233');

  const twoFactor = await api('/api/two-factor', { token });
  assert.deepEqual(twoFactor.data, []);
  assert.equal(twoFactor.object, 'list');

  const pubKeyRes = await api(`/api/users/${profile.id}/public-key`, { token });
  assert.equal(pubKeyRes.publicKey, publicKey);

  const badVerify = await apiRaw('/api/accounts/verify-password', { token, json: { masterPasswordHash: 'wrong' } });
  assert.equal(badVerify.status, 400);
  const verified = await api('/api/accounts/verify-password', { token, json: { masterPasswordHash: initialPasswordHash } });
  assert.equal(verified.Object, 'masterPasswordPolicy');

  const apiKey1 = await api('/api/accounts/api-key', { token, json: { masterPasswordHash: initialPasswordHash } });
  assert.equal(apiKey1.apiKey.length, 30);
  const apiKey1Again = await api('/api/accounts/api-key', { token, json: { masterPasswordHash: initialPasswordHash } });
  assert.equal(apiKey1Again.apiKey, apiKey1.apiKey);
  const apiKey2 = await api('/api/accounts/rotate-api-key', { token, json: { masterPasswordHash: initialPasswordHash } });
  assert.equal(apiKey2.apiKey.length, 30);
  assert.notEqual(apiKey2.apiKey, apiKey1.apiKey);

  const devicesList = await api('/api/devices', { token });
  assert.ok(devicesList.data.some((d) => d.identifier === deviceIdentifier));
  const singleDevice = await api(`/api/devices/identifier/${deviceIdentifier}`, { token });
  assert.equal(singleDevice.identifier, deviceIdentifier);
  await api(`/api/devices/identifier/${deviceIdentifier}/token`, {
    method: 'PUT',
    token,
    json: { pushToken: 'push-token-123' },
  });
  await api(`/api/devices/identifier/${deviceIdentifier}/clear-token`, { method: 'PUT' });

  step('bulk import and vault purge');
  await api('/api/ciphers/import', {
    token,
    json: {
      folders: [{ name: '2.imp-folder-0' }, { name: '2.imp-folder-1' }],
      ciphers: [
        {
          type: 2,
          name: '2.imp-note-0',
          notes: '2.note-0',
          favorite: true,
          encryptedFor: profile.id,
          secureNote: { type: 0 },
        },
        {
          type: 1,
          name: '2.imp-login-1',
          encryptedFor: profile.id,
          login: { username: '2.u', password: '2.p' },
        },
      ],
      folderRelationships: [
        { key: 0, value: 0 },
        { key: 1, value: 1 },
      ],
    },
  });
  const afterImport = await api('/api/sync', { token });
  assert.equal(afterImport.folders.length, 2);
  assert.equal(afterImport.ciphers.length, 2);
  const impFolder0 = afterImport.folders.find((f) => f.name === '2.imp-folder-0');
  const impFolder1 = afterImport.folders.find((f) => f.name === '2.imp-folder-1');
  assert.ok(impFolder0 && impFolder1);
  assert.ok(afterImport.ciphers.some((c) => c.name === '2.imp-note-0' && c.favorite && c.folderId === impFolder0.id));
  assert.ok(afterImport.ciphers.some((c) => c.name === '2.imp-login-1' && c.folderId === impFolder1.id));

  const orgPurge = await apiRaw('/api/ciphers/purge?organizationId=00000000-0000-0000-0000-000000000000', {
    token,
    json: { masterPasswordHash: initialPasswordHash },
  });
  assert.equal(orgPurge.status, 400);
  const afterOrgPurge = await api('/api/sync', { token });
  assert.equal(afterOrgPurge.ciphers.length, 2);

  const badPurge = await apiRaw('/api/ciphers/purge', { token, json: { masterPasswordHash: 'wrong' } });
  assert.equal(badPurge.status, 400);
  await api('/api/ciphers/purge', { token, json: { masterPasswordHash: initialPasswordHash } });
  const afterPurge = await api('/api/sync', { token });
  assert.equal(afterPurge.folders.length, 0);
  assert.equal(afterPurge.ciphers.length, 0);

  step('KDF change, password change, key rotation (stamp exception), security stamp and account deletion');
  const newKdfIter = 650_000;
  const kdfHash = Buffer.from(randomBytes(32)).toString('base64');
  await api('/api/accounts/kdf', {
    token,
    json: {
      masterPasswordHash: initialPasswordHash,
      authenticationData: {
        salt: email,
        kdf: { kdfType: 0, iterations: newKdfIter },
        masterPasswordAuthenticationHash: kdfHash,
      },
      unlockData: {
        salt: email,
        kdf: { kdfType: 0, iterations: newKdfIter },
        masterKeyWrappedUserKey: '2.kdf-user-key',
      },
    },
  });
  const preloginAfterKdf = await api('/identity/accounts/prelogin', { json: { email } });
  assert.equal(preloginAfterKdf.kdfIterations, newKdfIter);

  const iosOpts = PUSH_MOCK_URL ? { deviceType: '1', clientId: 'mobile' } : {};
  ({ token, deviceIdentifier } = await loginWith(kdfHash, iosOpts));
  const beforeRotate = await api('/api/sync', { token });
  if (!beforeRotate.userDecryption.userKeyId) {
    await api('/api/accounts/key-management/user-key-id', { token, json: { userKeyId: randomUUID() } });
  }
  const rotFolder = await api('/api/folders', { token, json: { name: '2.rot-folder-old' } });
  const rotCipher = await api('/api/ciphers', {
    token,
    json: {
      type: 2,
      name: '2.rot-cipher-old',
      notes: '2.old-notes',
      folderId: rotFolder.id,
      encryptedFor: profile.id,
      secureNote: { type: 0 },
    },
  });

  // Register push token on the acting iOS device and verify password change emits a LogOut push
  // carrying that acting device's push_uuid and identifier.
  let pwDevicePushUuid = null;
  if (PUSH_MOCK_URL) {
    await mockPush('/__mock/reset', { method: 'POST' });
    await api(`/api/devices/identifier/${deviceIdentifier}/token`, {
      method: 'PUT',
      token,
      json: { pushToken: 'apns-token-pw' },
    });
    const regState = await mockPush('/__mock/state');
    pwDevicePushUuid = regState.events.find((e) => e.path === '/push/register')?.body?.deviceId;
    assert.ok(pwDevicePushUuid);
    await mockPush('/__mock/reset', { method: 'POST' });
  }

  const newPassHash = Buffer.from(randomBytes(32)).toString('base64');
  await api('/api/accounts/password', {
    token,
    json: {
      masterPasswordHash: kdfHash,
      newMasterPasswordHash: newPassHash,
      key: '2.new-pass-user-key',
      masterPasswordHint: 'new hint',
    },
  });
  if (PUSH_MOCK_URL) {
    const { match: pwLogout } = await waitForPushEvent(
      (e) => e.path === '/push/send' && e.body.type === 11 && e.body.userId === profile.id,
      'LogOut push with acting device on password change',
    );
    assert.equal(pwLogout.body.deviceId, pwDevicePushUuid);
    assert.equal(pwLogout.body.identifier, deviceIdentifier);
  }

  // Immediately call rotate-user-account-keys with the SAME access token to verify stamp_exception works
  const rotKeyHash = Buffer.from(randomBytes(32)).toString('base64');
  await api('/api/accounts/key-management/rotate-user-account-keys', {
    token,
    json: {
      oldMasterKeyAuthenticationHash: newPassHash,
      accountUnlockData: {
        emergencyAccessUnlockData: [],
        organizationAccountRecoveryUnlockData: [],
        masterPasswordUnlockData: {
          kdfType: 0,
          kdfIterations: newKdfIter,
          email,
          masterKeyAuthenticationHash: rotKeyHash,
          masterKeyEncryptedUserKey: '2.rotated-user-key',
        },
      },
      accountKeys: {
        accountPublicKey: publicKey,
        userKeyEncryptedAccountPrivateKey: '2.rotated-private-key',
      },
      accountData: {
        folders: [{ id: rotFolder.id, name: '2.rot-folder-new' }],
        ciphers: [
          {
            id: rotCipher.id,
            type: 2,
            name: '2.rot-cipher-new',
            notes: '2.new-notes',
            folderId: rotFolder.id,
            encryptedFor: profile.id,
            secureNote: { type: 0 },
          },
        ],
        sends: [],
      },
    },
  });

  // Old JWT is now rejected after key rotation cleared stamp_exception
  const staleProfile = await apiRaw('/api/accounts/profile', { token });
  assert.equal(staleProfile.status, 401);

  ({ token, deviceIdentifier } = await loginWith(rotKeyHash, iosOpts));
  const afterRotate = await api('/api/sync', { token });
  assert.equal(afterRotate.profile.key, '2.rotated-user-key');
  assert.equal(afterRotate.userDecryption.userKeyId, null);
  assert.equal(afterRotate.folders[0].name, '2.rot-folder-new');
  assert.equal(afterRotate.ciphers[0].name, '2.rot-cipher-new');

  // Adding a cipher with a new key id after rotation succeeds (regression test for stale user.key_id)
  const newUserKeyId = randomUUID();
  await api('/api/accounts/key-management/user-key-id', { token, json: { userKeyId: newUserKeyId } });
  await api('/api/ciphers', {
    token,
    json: {
      type: 2,
      name: '2.after-rotate-cipher',
      encryptedFor: profile.id,
      encryptedByKeyId: newUserKeyId,
      secureNote: { type: 0 },
    },
  });

  // Security stamp deauthorizes sessions, deletes devices, sends LogOut push, and unregisters push devices
  let stampPushUuid = null;
  if (PUSH_MOCK_URL) {
    await mockPush('/__mock/reset', { method: 'POST' });
    await api(`/api/devices/identifier/${deviceIdentifier}/token`, {
      method: 'PUT',
      token,
      json: { pushToken: 'apns-token-stamp' },
    });
    const regState = await mockPush('/__mock/state');
    stampPushUuid = regState.events.find((e) => e.path === '/push/register')?.body?.deviceId;
    assert.ok(stampPushUuid);
    await mockPush('/__mock/reset', { method: 'POST' });
  }
  await api('/api/accounts/security-stamp', { token, json: { masterPasswordHash: rotKeyHash } });
  if (PUSH_MOCK_URL) {
    const { match: stampLogout } = await waitForPushEvent(
      (e) => e.path === '/push/send' && e.body.type === 11 && e.body.userId === profile.id,
      'LogOut push on security-stamp',
    );
    assert.equal(stampLogout.body.deviceId, null);
    assert.equal(stampLogout.body.identifier, null);
    const { state: afterStampUnreg } = await waitForPushEvent(
      (e) => e.path === '/push/delete' && e.body.id === stampPushUuid,
      'push unregister after security-stamp',
    );
    const logoutIdx = afterStampUnreg.events.findIndex((e) => e.path === '/push/send' && e.body.type === 11);
    const deleteIdx = afterStampUnreg.events.findIndex((e) => e.path === '/push/delete' && e.body.id === stampPushUuid);
    assert.ok(logoutIdx < deleteIdx, 'LogOut push must be sent before unregistering device');
  }
  const afterStamp = await apiRaw('/api/accounts/profile', { token });
  assert.equal(afterStamp.status, 401);
  const revokedWs = await apiRaw(`/notifications/hub?access_token=${encodeURIComponent(token)}`);
  assert.equal(revokedWs.status, 401);

  // Re-login and delete account (sends LogOut push then unregisters push devices)
  ({ token, deviceIdentifier } = await loginWith(rotKeyHash, iosOpts));
  const devicesAfterStamp = await api('/api/devices', { token });
  assert.equal(devicesAfterStamp.data.length, 1);
  let deletePushUuid = null;
  if (PUSH_MOCK_URL) {
    await mockPush('/__mock/reset', { method: 'POST' });
    await api(`/api/devices/identifier/${deviceIdentifier}/token`, {
      method: 'PUT',
      token,
      json: { pushToken: 'apns-token-delete' },
    });
    const regState = await mockPush('/__mock/state');
    deletePushUuid = regState.events.find((e) => e.path === '/push/register')?.body?.deviceId;
    assert.ok(deletePushUuid);
    await mockPush('/__mock/reset', { method: 'POST' });
  }
  await api('/api/accounts/delete', { token, json: { masterPasswordHash: rotKeyHash } });
  if (PUSH_MOCK_URL) {
    const { match: deleteLogout } = await waitForPushEvent(
      (e) => e.path === '/push/send' && e.body.type === 11 && e.body.userId === profile.id,
      'LogOut push on delete_account',
    );
    assert.equal(deleteLogout.body.deviceId, null);
    assert.equal(deleteLogout.body.identifier, null);
    const { state: afterDeleteUnreg } = await waitForPushEvent(
      (e) => e.path === '/push/delete' && e.body.id === deletePushUuid,
      'push unregister after delete_account',
    );
    const logoutIdx = afterDeleteUnreg.events.findIndex((e) => e.path === '/push/send' && e.body.type === 11);
    const deleteIdx = afterDeleteUnreg.events.findIndex((e) => e.path === '/push/delete' && e.body.id === deletePushUuid);
    assert.ok(logoutIdx < deleteIdx, 'LogOut push must be sent before unregistering device');
  }

  const loginAfterDelete = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: rotKeyHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'e2e-deleted',
    },
  });
  assert.equal(loginAfterDelete.status, 400);
}

if (BASE_URL) {
  console.log(`Testing ${BASE_URL}`);
  const { masterPasswordHash, publicKey } = await register();
  await tokens(masterPasswordHash);
  cli();
  await accountManagement(masterPasswordHash, publicKey);
  console.log('All checks passed');
} else {
  await testLocalWorker();
}
