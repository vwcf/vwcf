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
  createHash,
  createHmac,
  createSign,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { createServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BASE_URL = process.env.VWCF_URL?.replace(/\/$/, '');
const PUSH_MOCK_URL = process.env.VWCF_PUSH_MOCK_URL?.replace(/\/$/, '');
const YUBICO_MOCK_URL = process.env.VWCF_YUBICO_MOCK_URL?.replace(/\/$/, '');
const SMTP_MOCK_URL = process.env.VWCF_SMTP_MOCK_URL?.replace(/\/$/, '');
const HAS_R2 = process.env.VWCF_HAS_R2 === '1';
const TEST_SCHEDULED = process.env.VWCF_TEST_SCHEDULED === '1';
const PERSIST_TO = process.env.VWCF_PERSIST_TO;
const TEST_LIMITS = process.env.VWCF_TEST_LIMITS === '1';
const NO_R2_CHECK_ONLY = process.env.VWCF_NO_R2_CHECK === '1';
const EMAIL_SMTP_CHECK = process.env.VWCF_EMAIL_SMTP_CHECK === '1';
const EMAIL_BINDING_CHECK = process.env.VWCF_EMAIL_BINDING_CHECK === '1';
const ADMIN_CHECK = process.env.VWCF_ADMIN_CHECK === '1';
const ADMIN_TOKEN = process.env.VWCF_ADMIN_TOKEN ?? 'e2e-admin-secret-token-0123456789';
const LOCAL_E2E = process.env.VWCF_LOCAL_E2E === '1';
const PUSH_INSTALL_ID = 'e2e-install-id';
const PUSH_INSTALL_KEY = 'e2e-install-key';
const YUBICO_CLIENT_ID = '12345';
// Yubico API keys are 20-byte (160-bit) base64-encoded HMAC-SHA1 secrets
const YUBICO_SECRET_KEY = Buffer.from('01234567890123456789').toString('base64');
const SMTP_USER = 'e2e-smtp-user';
const SMTP_PASS = 'e2e-smtp-pass';
const SMTP_FROM = 'vault@example.com';
const LOCAL_PORT = 8788;
const CLI_VERSION = process.env.BW_CLI_VERSION ?? '2026.11.1';
const KDF_ITERATIONS = 600_000;

const email = `e2e-${randomUUID()}@example.com`;
const password = `Password-${randomUUID()}`;

function buildMultipart(parts) {
  const boundary = `----vwcfE2e${randomBytes(12).toString('hex')}`;
  const chunks = [];
  for (const part of parts) {
    let disp = `form-data; name="${part.name}"`;
    if (part.filename !== undefined) disp += `; filename="${part.filename}"`;
    let header = `--${boundary}\r\nContent-Disposition: ${disp}\r\n`;
    if (part.contentType) header += `Content-Type: ${part.contentType}\r\n`;
    header += '\r\n';
    chunks.push(Buffer.from(header, 'utf8'));
    chunks.push(Buffer.isBuffer(part.value) ? part.value : Buffer.from(String(part.value), 'utf8'));
    chunks.push(Buffer.from('\r\n', 'utf8'));
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(chunks),
  };
}

async function apiMultipartRaw(path, { parts, token, headers = {} }) {
  const { contentType, body } = buildMultipart(parts);
  const init = {
    method: 'POST',
    headers: { connection: 'close', 'content-type': contentType, ...headers },
    body,
  };
  if (token) init.headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${path}`, init);
  const text = await res.text();
  return { status: res.status, ok: res.ok, text };
}

async function apiMultipart(path, opts) {
  const { status, ok, text } = await apiMultipartRaw(path, opts);
  if (!ok) throw new Error(`POST (multipart) ${path}: HTTP ${status} ${text}`);
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function fetchBytes(url, method = 'GET') {
  const res = await fetch(url, { method, headers: { connection: 'close' } });
  const buf = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    ok: res.ok,
    buf,
    contentType: res.headers.get('content-type'),
    contentLength: res.headers.get('content-length'),
  };
}

// Production wrangler.jsonc enforces LOGIN_RATELIMIT = 10 password grants per 60s per IP.
// When testing a deployed Worker (VWCF_URL without VWCF_LOCAL_E2E), serialize and pace password
// grants so the suite stays under the production limit instead of failing with HTTP 429.
const passwordGrantTimestamps = [];
let paceQueue = Promise.resolve();
function pacePasswordGrant(slots = 1) {
  if (LOCAL_E2E) return Promise.resolve();
  const run = async () => {
    const windowMs = 62_000;
    const limit = 9;
    for (;;) {
      const now = Date.now();
      while (passwordGrantTimestamps.length > 0 && now - passwordGrantTimestamps[0] >= windowMs) {
        passwordGrantTimestamps.shift();
      }
      if (passwordGrantTimestamps.length + slots <= limit) break;
      const dropIdx = passwordGrantTimestamps.length + slots - limit - 1;
      const waitMs = windowMs - (now - passwordGrantTimestamps[dropIdx]);
      if (waitMs > 0) {
        step(`waiting ${Math.ceil(waitMs / 1000)}s for remote LOGIN_RATELIMIT window`);
        await new Promise((resolve) => setTimeout(resolve, waitMs));
      }
    }
    const ts = Date.now();
    for (let i = 0; i < slots; i++) passwordGrantTimestamps.push(ts);
  };
  paceQueue = paceQueue.then(run, run);
  return paceQueue;
}

async function apiRaw(path, { method, form, json, token, headers = {}, skipPace = false } = {}) {
  if (!skipPace && path === '/identity/connect/token' && (form?.grant_type === 'password' || form?.grant_type === 'client_credentials')) {
    await pacePasswordGrant();
  }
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

  await attachmentsAndSends(refreshed.access_token, profile.id);
  await liveSync(refreshed.access_token, profile.id, deviceIdentifier);
  await loginWithDevice(masterPasswordHash, refreshed.access_token, profile.id, deviceIdentifier);
  if (PUSH_MOCK_URL) {
    await pushRelay(masterPasswordHash, profile.id, refreshed.access_token, deviceIdentifier);
  }
}

async function attachmentsAndSends(token, profileId) {
  const futureIso = (ms) => new Date(Date.now() + ms).toISOString();

  step('Text Sends: create, password auth, access limit, edit, remove-password and delete');
  const farFuture = await apiRaw('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.too-far',
      key: '2.send-key',
      deletionDate: futureIso(40 * 86_400_000),
      disabled: false,
      text: { text: '2.secret', hidden: false },
    },
  });
  assert.equal(farFuture.status, 400);

  const fileOnTextEndpoint = await apiRaw('/api/sends', {
    token,
    json: {
      type: 1,
      name: '2.wrong-endpoint',
      key: '2.send-key',
      deletionDate: futureIso(86_400_000),
      disabled: false,
      file: { fileName: '2.file' },
    },
  });
  assert.equal(fileOnTextEndpoint.status, 400);

  const sendPasswordHash = Buffer.from(randomBytes(32)).toString('base64');
  const textSend = await api('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.text-send-name',
      notes: '2.text-send-notes',
      key: '2.text-send-key',
      password: sendPasswordHash,
      maxAccessCount: 2,
      deletionDate: futureIso(7 * 86_400_000),
      disabled: false,
      hideEmail: false,
      text: { text: '2.secret-body', hidden: true, response: 'strip-me' },
    },
  });
  assert.equal(textSend.object, 'send');
  assert.equal(textSend.type, 0);
  assert.equal(textSend.authType, 1);
  assert.equal(textSend.hideEmail, false);
  assert.equal(textSend.text.text, '2.secret-body');
  assert.equal(textSend.text.response, undefined);
  assert.ok(textSend.accessId);

  const sendsList = await api('/api/sends', { token });
  assert.ok(sendsList.data.some((s) => s.id === textSend.id));
  const fetchedSend = await api(`/api/sends/${textSend.id}`, { token });
  assert.equal(fetchedSend.id, textSend.id);
  const syncWithSend = await api('/api/sync', { token });
  assert.ok(syncWithSend.sends.some((s) => s.id === textSend.id));

  // Missing password -> 400 password_hash_b64_required
  const missingPw = await apiRaw('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: textSend.accessId },
  });
  assert.equal(missingPw.status, 400);
  assert.equal(JSON.parse(missingPw.text).send_access_error_type, 'password_hash_b64_required');

  // Wrong password -> 404 password_hash_b64_invalid
  const wrongPw = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'send_access',
      client_id: 'web',
      send_id: textSend.accessId,
      password_hash_b64: 'wrong-password-hash',
    },
  });
  assert.equal(wrongPw.status, 404);
  assert.equal(JSON.parse(wrongPw.text).send_access_error_type, 'password_hash_b64_invalid');

  // Correct password -> access #1 succeeds and reveals creator email
  const sendToken1 = await api('/identity/connect/token', {
    form: {
      grant_type: 'send_access',
      client_id: 'web',
      send_id: textSend.accessId,
      password_hash_b64: sendPasswordHash,
    },
  });
  assert.equal(sendToken1.scope, 'api.send.access');
  const access1 = await api('/api/sends/access', { method: 'POST', token: sendToken1.access_token });
  assert.equal(access1.object, 'send-access');
  assert.equal(access1.creatorIdentifier, email);
  assert.equal(access1.text.text, '2.secret-body');

  // Remove password and hide creator email
  const noPwSend = await api(`/api/sends/${textSend.id}/remove-password`, { method: 'PUT', token });
  assert.equal(noPwSend.authType, 2);
  assert.equal(noPwSend.password, null);
  assert.equal(noPwSend.accessCount, 1);

  const editedSend = await api(`/api/sends/${textSend.id}`, {
    method: 'PUT',
    token,
    json: {
      type: 0,
      name: '2.text-send-edited',
      key: '2.text-send-key',
      maxAccessCount: 2,
      deletionDate: futureIso(7 * 86_400_000),
      disabled: false,
      hideEmail: true,
      text: { text: '2.secret-body-2', hidden: false },
    },
  });
  assert.equal(editedSend.name, '2.text-send-edited');
  assert.equal(editedSend.hideEmail, true);

  // Access #2 without password succeeds and hides creator email
  const sendToken2 = await api('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: textSend.accessId },
  });
  const access2 = await api('/api/sends/access', { method: 'POST', token: sendToken2.access_token });
  assert.equal(access2.creatorIdentifier, null);
  assert.equal(access2.text.text, '2.secret-body-2');

  // Access #3 exceeds maxAccessCount (2) -> 404 on both /sends/access and new token grant
  const access3 = await apiRaw('/api/sends/access', { method: 'POST', token: sendToken2.access_token });
  assert.equal(access3.status, 404);
  const tokenAfterMax = await apiRaw('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: textSend.accessId },
  });
  assert.equal(tokenAfterMax.status, 404);
  assert.equal(JSON.parse(tokenAfterMax.text).send_access_error_type, 'send_id_invalid');

  await api(`/api/sends/${textSend.id}`, { method: 'DELETE', token });
  assert.equal((await apiRaw(`/api/sends/${textSend.id}`, { token })).status, 400);

  // Disabled and expired Sends are rejected by both send_access grant and /api/sends/access
  const stateSend = await api('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.state-send',
      key: '2.state-key',
      deletionDate: futureIso(86_400_000),
      disabled: false,
      text: { text: '2.state-body', hidden: false },
    },
  });
  const stateTok = await api('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: stateSend.accessId },
  });
  await api(`/api/sends/${stateSend.id}`, {
    method: 'PUT',
    token,
    json: {
      type: 0,
      name: '2.state-send',
      key: '2.state-key',
      deletionDate: futureIso(86_400_000),
      disabled: true,
      text: { text: '2.state-body', hidden: false },
    },
  });
  assert.equal((await apiRaw('/api/sends/access', { method: 'POST', token: stateTok.access_token })).status, 404);
  assert.equal(
    (await apiRaw('/identity/connect/token', {
      form: { grant_type: 'send_access', client_id: 'web', send_id: stateSend.accessId },
    })).status,
    404,
  );
  await api(`/api/sends/${stateSend.id}`, {
    method: 'PUT',
    token,
    json: {
      type: 0,
      name: '2.state-send',
      key: '2.state-key',
      expirationDate: futureIso(-60_000),
      deletionDate: futureIso(86_400_000),
      disabled: false,
      text: { text: '2.state-body', hidden: false },
    },
  });
  assert.equal((await apiRaw('/api/sends/access', { method: 'POST', token: stateTok.access_token })).status, 404);
  await api(`/api/sends/${stateSend.id}`, { method: 'DELETE', token });

  if (!HAS_R2) return;

  step('Attachments (v2, legacy, download, size validation and R2 cleanup)');
  const cipher = await api('/api/ciphers', {
    token,
    json: {
      type: 2,
      name: '2.att-cipher',
      notes: '2.att-notes',
      encryptedFor: profileId,
      secureNote: { type: 0 },
    },
  });

  // Include base64 `/` characters in the encrypted filename to verify multer preserves raw names
  const attPayload = randomBytes(4096);
  const rawAttName = '2.abc/def+ghi==|encrypted/name==';
  const v2Init = await api(`/api/ciphers/${cipher.id}/attachment/v2`, {
    token,
    json: { key: '2.att-key-v2', fileName: rawAttName, fileSize: attPayload.length },
  });
  assert.equal(v2Init.object, 'attachment-fileUpload');
  assert.equal(v2Init.fileUploadType, 0);
  assert.ok(v2Init.attachmentId && v2Init.url === `/ciphers/${cipher.id}/attachment/${v2Init.attachmentId}`);

  await apiMultipart(`/api${v2Init.url}`, {
    token,
    parts: [{ name: 'data', filename: rawAttName, contentType: 'application/octet-stream', value: attPayload }],
  });

  // Duplicate v2 upload must fail without deleting the committed attachment or its R2 blob
  const dupV2 = await apiMultipartRaw(`/api${v2Init.url}`, {
    token,
    parts: [{ name: 'data', filename: rawAttName, value: randomBytes(16) }],
  });
  assert.equal(dupV2.status, 400);

  const attMeta = await api(`/api/ciphers/${cipher.id}/attachment/${v2Init.attachmentId}`, { token });
  assert.equal(attMeta.id, v2Init.attachmentId);
  assert.equal(attMeta.fileName, rawAttName);
  assert.equal(attMeta.size, String(attPayload.length));
  assert.equal(attMeta.key, '2.att-key-v2');
  assert.ok(attMeta.url.includes(`/attachments/${cipher.id}/${v2Init.attachmentId}?token=`));

  const downloadedAtt = await fetchBytes(attMeta.url);
  assert.equal(downloadedAtt.status, 200);
  assert.deepEqual(downloadedAtt.buf, attPayload);

  // Failed share replacement preserves the existing attachment; valid replacement replaces it cleanly
  const badShare = await apiMultipartRaw(`/api/ciphers/${cipher.id}/attachment/${v2Init.attachmentId}/share`, {
    token,
    parts: [{ name: 'data', filename: '2.bad-replace', value: Buffer.from('missing-key') }],
  });
  assert.equal(badShare.status, 400);
  assert.deepEqual((await fetchBytes(attMeta.url)).buf, attPayload);

  const sharePayload = randomBytes(2048);
  const sharedCipher = await apiMultipart(`/api/ciphers/${cipher.id}/attachment/${v2Init.attachmentId}/share`, {
    token,
    parts: [
      { name: 'key', value: '2.shared-att-key' },
      { name: 'data', filename: rawAttName, contentType: 'application/octet-stream', value: sharePayload },
    ],
  });
  assert.equal(sharedCipher.attachments.length, 1);
  const replacedAtt = sharedCipher.attachments[0];
  assert.notEqual(replacedAtt.id, v2Init.attachmentId);
  assert.equal((await fetchBytes(attMeta.url)).status, 404);
  assert.deepEqual((await fetchBytes(replacedAtt.url)).buf, sharePayload);

  // Re-create v2 attachment on cipher so subsequent assertions verify attMeta as well
  const v2AgainInit = await api(`/api/ciphers/${cipher.id}/attachment/v2`, {
    token,
    json: { key: '2.att-key-v2', fileName: rawAttName, fileSize: attPayload.length },
  });
  await apiMultipart(`/api${v2AgainInit.url}`, {
    token,
    parts: [{ name: 'data', filename: rawAttName, contentType: 'application/octet-stream', value: attPayload }],
  });
  await api(`/api/ciphers/${cipher.id}/attachment/${replacedAtt.id}`, { method: 'DELETE', token });
  const attMeta2 = await api(`/api/ciphers/${cipher.id}/attachment/${v2AgainInit.attachmentId}`, { token });
  Object.assign(attMeta, attMeta2);
  v2Init.attachmentId = v2AgainInit.attachmentId;

  // HEAD on attachment download returns headers with an empty body
  const headAtt = await fetchBytes(attMeta.url, 'HEAD');
  assert.equal(headAtt.status, 200);
  assert.equal(headAtt.buf.length, 0);
  assert.equal(headAtt.contentLength, String(attPayload.length));

  // Missing or tampered download token is rejected with 404
  assert.equal((await fetchBytes(`${BASE_URL}/attachments/${cipher.id}/${v2Init.attachmentId}`)).status, 404);
  const badAttDownload = await fetchBytes(`${BASE_URL}/attachments/${cipher.id}/${v2Init.attachmentId}?token=invalid`);
  assert.equal(badAttDownload.status, 404);

  // Unauthenticated multipart route returns 401 even without Content-Type
  assert.equal((await apiRaw(`/api/ciphers/${cipher.id}/attachment`, { method: 'POST' })).status, 401);

  // Oversized "key" field (>32 KiB FORM_LIMIT) is rejected by multer constraints
  const oversizedKey = await apiMultipartRaw(`/api/ciphers/${cipher.id}/attachment`, {
    token,
    parts: [
      { name: 'key', value: 'k'.repeat(40 * 1024) },
      { name: 'data', filename: '2.small', value: Buffer.from('x') },
    ],
  });
  assert.equal(oversizedKey.status, 400);

  // Sync and single cipher GET include the attachment
  const cipherWithAtt = await api(`/api/ciphers/${cipher.id}`, { token });
  assert.equal(cipherWithAtt.attachments.length, 1);
  assert.equal(cipherWithAtt.attachments[0].id, v2Init.attachmentId);

  // v2 size mismatch (>1 MiB over declared) fails with 400 and cleans up the DB record
  const badInit = await api(`/api/ciphers/${cipher.id}/attachment/v2`, {
    token,
    json: { key: '2.att-key-bad', fileName: '2.mismatch', fileSize: 10 },
  });
  const mismatchRes = await apiMultipartRaw(`/api${badInit.url}`, {
    token,
    parts: [{ name: 'data', filename: '2.mismatch', value: randomBytes(1024 * 1024 + 64) }],
  });
  assert.equal(mismatchRes.status, 400);
  assert.equal((await apiRaw(`/api/ciphers/${cipher.id}/attachment/${badInit.attachmentId}`, { token })).status, 400);

  // Legacy attachment upload (POST /api/ciphers/{id}/attachment)
  const legacyPayload = randomBytes(1024);
  const legacyName = '2.legacy/slash+file==|mac';
  const afterLegacy = await apiMultipart(`/api/ciphers/${cipher.id}/attachment`, {
    token,
    parts: [
      { name: 'key', value: '2.legacy-key' },
      { name: 'data', filename: legacyName, contentType: 'application/octet-stream', value: legacyPayload },
    ],
  });
  const legacyAtt = afterLegacy.attachments.find((a) => a.fileName === legacyName);
  assert.ok(legacyAtt);
  const legacyDownload = await fetchBytes(legacyAtt.url);
  assert.equal(legacyDownload.status, 200);
  assert.deepEqual(legacyDownload.buf, legacyPayload);

  // Deleting an attachment removes both DB record and R2 object
  const delAttRes = await api(`/api/ciphers/${cipher.id}/attachment/${legacyAtt.id}`, { method: 'DELETE', token });
  assert.equal(delAttRes.cipher.attachments.length, 1);
  assert.equal((await fetchBytes(legacyAtt.url)).status, 404);

  // >10 MiB attachment exercises the streaming R2 multipart upload and zero-copy streaming download paths
  const largePayload = randomBytes(10 * 1024 * 1024 + 128 * 1024);
  const largeSha256 = createHash('sha256').update(largePayload).digest('hex');
  const largeInit = await api(`/api/ciphers/${cipher.id}/attachment/v2`, {
    token,
    json: { key: '2.large-key', fileName: '2.large/file.bin', fileSize: largePayload.length },
  });
  await apiMultipart(`/api${largeInit.url}`, {
    token,
    parts: [{ name: 'data', filename: '2.large/file.bin', contentType: 'application/octet-stream', value: largePayload }],
  });
  const largeMeta = await api(`/api/ciphers/${cipher.id}/attachment/${largeInit.attachmentId}`, { token });
  const largeDl = await fetchBytes(largeMeta.url);
  assert.equal(largeDl.status, 200);
  assert.equal(largeDl.buf.length, largePayload.length);
  assert.equal(createHash('sha256').update(largeDl.buf).digest('hex'), largeSha256);

  if (TEST_LIMITS) {
    // Local Worker sets USER_ATTACHMENT_LIMIT=11264 KiB; 10.125 MiB + 4 KiB used, so +2 MiB exceeds it
    const overAttLimit = await apiRaw(`/api/ciphers/${cipher.id}/attachment/v2`, {
      token,
      json: { key: '2.over', fileName: '2.over', fileSize: 2 * 1024 * 1024 },
    });
    assert.equal(overAttLimit.status, 400);
    assert.match(overAttLimit.text, /storage limit/i);
  }

  // Deleting the cipher removes remaining attachment blobs from R2
  await api(`/api/ciphers/${cipher.id}`, { method: 'DELETE', token });
  assert.equal((await fetchBytes(attMeta.url)).status, 404);
  assert.equal((await fetchBytes(largeMeta.url)).status, 404);

  // 0-byte attachment upload + bulk hard delete (DELETE /api/ciphers) R2 cleanup
  const bulkCipher = await api('/api/ciphers', {
    token,
    json: { type: 2, name: '2.bulk-att-cipher', encryptedFor: profileId, secureNote: { type: 0 } },
  });
  const emptyInit = await api(`/api/ciphers/${bulkCipher.id}/attachment/v2`, {
    token,
    json: { key: '2.empty-key', fileName: '2.empty', fileSize: 0 },
  });
  await apiMultipart(`/api${emptyInit.url}`, {
    token,
    parts: [{ name: 'data', filename: '2.empty', value: Buffer.alloc(0) }],
  });
  const emptyMeta = await api(`/api/ciphers/${bulkCipher.id}/attachment/${emptyInit.attachmentId}`, { token });
  const emptyDl = await fetchBytes(emptyMeta.url);
  assert.equal(emptyDl.status, 200);
  assert.equal(emptyDl.buf.length, 0);
  await api('/api/ciphers', { method: 'DELETE', token, json: { ids: [bulkCipher.id] } });
  assert.equal((await fetchBytes(emptyMeta.url)).status, 404);

  step('File Sends (v2 upload, raw slash filename, signed R2 download, access limit and cleanup)');
  const sendFilePayload = randomBytes(8192);
  const rawSendFileName = '2.send/iv+slash==|ct/name==';
  const fileSendInit = await api('/api/sends/file/v2', {
    token,
    json: {
      type: 1,
      name: '2.file-send',
      key: '2.file-send-key',
      maxAccessCount: 1,
      deletionDate: futureIso(7 * 86_400_000),
      disabled: false,
      file: { fileName: rawSendFileName },
      fileLength: sendFilePayload.length,
    },
  });
  assert.equal(fileSendInit.object, 'send-fileUpload');
  assert.equal(fileSendInit.fileUploadType, 0);
  const fileSend = fileSendInit.sendResponse;
  const fileId = fileSend.file.id;
  assert.ok(fileId && fileSendInit.url === `/sends/${fileSend.id}/file/${fileId}`);

  // Mismatched filename and mismatched size are rejected
  const wrongNameUpload = await apiMultipartRaw(`/api${fileSendInit.url}`, {
    token,
    parts: [{ name: 'data', filename: '2.wrong-name', value: sendFilePayload }],
  });
  assert.equal(wrongNameUpload.status, 400);
  const wrongSizeUpload = await apiMultipartRaw(`/api${fileSendInit.url}`, {
    token,
    parts: [{ name: 'data', filename: rawSendFileName, value: sendFilePayload.subarray(0, 100) }],
  });
  assert.equal(wrongSizeUpload.status, 400);

  // Exact match upload succeeds, and a second upload cannot overwrite the write-once File Send blob
  await apiMultipart(`/api${fileSendInit.url}`, {
    token,
    parts: [{ name: 'data', filename: rawSendFileName, contentType: 'application/octet-stream', value: sendFilePayload }],
  });
  const overwriteRes = await apiMultipartRaw(`/api${fileSendInit.url}`, {
    token,
    parts: [{ name: 'data', filename: rawSendFileName, value: randomBytes(sendFilePayload.length) }],
  });
  assert.equal(overwriteRes.status, 400);

  if (TEST_LIMITS) {
    // Local Worker sets USER_SEND_LIMIT=1024 KiB; declaring a 2 MiB File Send is rejected
    const overSendLimit = await apiRaw('/api/sends/file/v2', {
      token,
      json: {
        type: 1,
        name: '2.over-send',
        key: '2.over-send-key',
        deletionDate: futureIso(86_400_000),
        disabled: false,
        file: { fileName: '2.over' },
        fileLength: 2 * 1024 * 1024,
      },
    });
    assert.equal(overSendLimit.status, 400);
    assert.match(overSendLimit.text, /storage limit/i);
  }

  // Obtain send_access token -> /sends/access does NOT increment access count for file Sends
  const fileSendTok = await api('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: fileSend.accessId },
  });
  const fileAccessInfo = await api('/api/sends/access', { method: 'POST', token: fileSendTok.access_token });
  assert.equal(fileAccessInfo.file.id, fileId);
  assert.equal((await api(`/api/sends/${fileSend.id}`, { token })).accessCount, 0);

  // /sends/access/file/{fileId} increments access count to 1 and returns signed download URL
  const dlInfo = await api(`/api/sends/access/file/${fileId}`, { method: 'POST', token: fileSendTok.access_token });
  assert.equal(dlInfo.object, 'send-fileDownload');
  assert.equal(dlInfo.id, fileId);
  const dlResp = await fetchBytes(dlInfo.url);
  assert.equal(dlResp.status, 200);
  assert.deepEqual(dlResp.buf, sendFilePayload);

  // HEAD on File Send download returns headers with an empty body
  const headSend = await fetchBytes(dlInfo.url, 'HEAD');
  assert.equal(headSend.status, 200);
  assert.equal(headSend.buf.length, 0);
  assert.equal(headSend.contentLength, String(sendFilePayload.length));

  // File download JWT (`sub = send_id/file_id`) must not be accepted as a SendHeaders token
  const dlJwt = new URL(dlInfo.url).searchParams.get('t');
  assert.ok(dlJwt);
  const misusedTok = await apiRaw('/api/sends/access', { method: 'POST', token: dlJwt });
  assert.equal(misusedTok.status, 401);

  // Missing or invalid download token returns 404
  assert.equal((await fetchBytes(`${BASE_URL}/api/sends/${fileSend.id}/${fileId}`)).status, 404);
  assert.equal((await fetchBytes(`${BASE_URL}/api/sends/${fileSend.id}/${fileId}?t=invalid`)).status, 404);

  // Both /sends/access and /sends/access/file/{fileId} are blocked once maxAccessCount = 1 is reached
  const accessAfterMax = await apiRaw('/api/sends/access', { method: 'POST', token: fileSendTok.access_token });
  assert.equal(accessAfterMax.status, 404);
  const dlSecond = await apiRaw(`/api/sends/access/file/${fileId}`, { method: 'POST', token: fileSendTok.access_token });
  assert.equal(dlSecond.status, 404);

  // Deleting the File Send removes the R2 file too
  await api(`/api/sends/${fileSend.id}`, { method: 'DELETE', token });
  assert.equal((await fetchBytes(dlInfo.url)).status, 404);

  if (TEST_SCHEDULED) {
    step('Scheduled cron purge removes expired Sends and their R2 blobs');
    const expPayload = randomBytes(512);
    const deleteAt = Date.now() + 5000;
    const expInit = await api('/api/sends/file/v2', {
      token,
      json: {
        type: 1,
        name: '2.expiring-send',
        key: '2.exp-key',
        deletionDate: new Date(deleteAt).toISOString(),
        disabled: false,
        file: { fileName: '2.exp-file' },
        fileLength: expPayload.length,
      },
    });
    await apiMultipart(`/api${expInit.url}`, {
      token,
      parts: [{ name: 'data', filename: '2.exp-file', value: expPayload }],
    });
    const expTok = await api('/identity/connect/token', {
      form: { grant_type: 'send_access', client_id: 'web', send_id: expInit.sendResponse.accessId },
    });
    const expDl = await api(`/api/sends/access/file/${expInit.sendResponse.file.id}`, {
      method: 'POST',
      token: expTok.access_token,
    });
    assert.equal((await fetchBytes(expDl.url)).status, 200);

    const waitMs = Math.max(0, deleteAt - Date.now() + 250);
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
    const sched = await apiRaw('/__scheduled');
    assert.equal(sched.status, 200);

    const sendsAfterPurge = await api('/api/sends', { token });
    assert.ok(!sendsAfterPurge.data.some((s) => s.id === expInit.sendResponse.id));
    assert.equal((await fetchBytes(expDl.url)).status, 404);

    if (PERSIST_TO) {
      step('Scheduled cron purge removes expired trashed ciphers and their R2 blobs');
      const trashFolder = await api('/api/folders', { token, json: { name: '2.trash-folder' } });
      const oldTrashed = await api('/api/ciphers', {
        token,
        json: {
          type: 2,
          name: '2.old-trashed',
          folderId: trashFolder.id,
          favorite: true,
          encryptedFor: profileId,
          secureNote: { type: 0 },
        },
      });
      await api('/api/ciphers/archive', { method: 'PUT', token, json: { ids: [oldTrashed.id] } });
      const recentTrashed = await api('/api/ciphers', {
        token,
        json: { type: 2, name: '2.recent-trashed', encryptedFor: profileId, secureNote: { type: 0 } },
      });
      const activeCipher = await api('/api/ciphers', {
        token,
        json: { type: 2, name: '2.active-cipher', encryptedFor: profileId, secureNote: { type: 0 } },
      });

      // Attach an R2 blob to oldTrashed so we verify attachment cleanup on auto-purge
      const oldAttPayload = randomBytes(512);
      const oldAttInit = await api(`/api/ciphers/${oldTrashed.id}/attachment/v2`, {
        token,
        json: { key: '2.old-att-key', fileName: '2.old-att', fileSize: oldAttPayload.length },
      });
      await apiMultipart(`/api${oldAttInit.url}`, {
        token,
        parts: [{ name: 'data', filename: '2.old-att', contentType: 'application/octet-stream', value: oldAttPayload }],
      });
      const oldAttMeta = await api(`/api/ciphers/${oldTrashed.id}/attachment/${oldAttInit.attachmentId}`, { token });
      assert.equal((await fetchBytes(oldAttMeta.url)).status, 200);

      await api(`/api/ciphers/${oldTrashed.id}/delete`, { method: 'PUT', token });
      await api(`/api/ciphers/${recentTrashed.id}/delete`, { method: 'PUT', token });

      const revBeforeTrashPurge = await api('/api/accounts/revision-date', { token });

      // Backdate only oldTrashed.deleted_at past TRASH_AUTO_DELETE_DAYS=1 in local D1 SQLite
      const d1Dir = join(PERSIST_TO, 'v3', 'd1', 'miniflare-D1DatabaseObject');
      const sqliteFile = readdirSync(d1Dir).find((f) => f.endsWith('.sqlite'));
      assert.ok(sqliteFile, `expected local D1 sqlite file in ${d1Dir}`);
      const db = new DatabaseSync(join(d1Dir, sqliteFile));
      try {
        db.exec('PRAGMA busy_timeout = 5000');
        const info = db
          .prepare("UPDATE ciphers SET deleted_at = datetime('now', '-2 days') WHERE uuid = ?")
          .run(oldTrashed.id);
        assert.equal(info.changes, 1);
      } finally {
        db.close();
      }

      await new Promise((r) => setTimeout(r, 20));
      const trashSched = await apiRaw('/__scheduled');
      assert.equal(trashSched.status, 200);

      const syncAfterTrashPurge = await api('/api/sync', { token });
      assert.ok(!syncAfterTrashPurge.ciphers.some((c) => c.id === oldTrashed.id), 'old trashed cipher must be purged');
      const keptTrashed = syncAfterTrashPurge.ciphers.find((c) => c.id === recentTrashed.id);
      assert.ok(keptTrashed?.deletedDate, 'recently trashed cipher must be kept');
      const keptActive = syncAfterTrashPurge.ciphers.find((c) => c.id === activeCipher.id);
      assert.ok(keptActive && keptActive.deletedDate === null, 'active cipher must be kept');
      assert.equal((await fetchBytes(oldAttMeta.url)).status, 404, 'R2 attachment blob must be deleted');

      // Verify purge removed the cipher and all related rows in local D1 SQLite
      const verifyDb = new DatabaseSync(join(d1Dir, sqliteFile));
      try {
        verifyDb.exec('PRAGMA busy_timeout = 5000');
        for (const [table, col] of [
          ['ciphers', 'uuid'],
          ['folders_ciphers', 'cipher_uuid'],
          ['ciphers_collections', 'cipher_uuid'],
          ['attachments', 'cipher_uuid'],
          ['favorites', 'cipher_uuid'],
          ['archives', 'cipher_uuid'],
        ]) {
          const row = verifyDb.prepare(`SELECT COUNT(*) AS cnt FROM ${table} WHERE ${col} = ?`).get(oldTrashed.id);
          assert.equal(row.cnt, 0, `expected 0 rows in ${table} for purged cipher ${oldTrashed.id}`);
        }
      } finally {
        verifyDb.close();
      }

      const revAfterTrashPurge = await api('/api/accounts/revision-date', { token });
      assert.ok(
        revAfterTrashPurge > revBeforeTrashPurge,
        `expected revision date to advance after trash purge (${revBeforeTrashPurge} -> ${revAfterTrashPurge})`,
      );

      // Cleanup remaining test ciphers and folder
      await api(`/api/ciphers/${recentTrashed.id}`, { method: 'DELETE', token });
      await api(`/api/ciphers/${activeCipher.id}`, { method: 'DELETE', token });
      await api(`/api/folders/${trashFolder.id}`, { method: 'DELETE', token });
    }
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

  // Send mutations emit SyncSendCreate (12), SyncSendUpdate (13), and SyncSendDelete (14).
  const pushSend = await api('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.push-send',
      key: '2.push-send-key',
      deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      disabled: false,
      text: { text: '2.body', hidden: false },
    },
  });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 12 && e.body.payload?.id === pushSend.id,
    'SyncSendCreate',
  );
  await api(`/api/sends/${pushSend.id}`, {
    method: 'PUT',
    token,
    json: {
      type: 0,
      name: '2.push-send-updated',
      key: '2.push-send-key',
      deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      disabled: false,
      text: { text: '2.body-2', hidden: false },
    },
  });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 13 && e.body.payload?.id === pushSend.id,
    'SyncSendUpdate',
  );
  // Anonymous Send access triggers SyncSendUpdate via ANON_PUSH_DEVICE (zero UUID)
  const anonSendTok = await api('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: pushSend.accessId },
  });
  await api('/api/sends/access', { method: 'POST', token: anonSendTok.access_token });
  await waitForPushEvent(
    (e) =>
      e.path === '/push/send' &&
      e.body.type === 13 &&
      e.body.payload?.id === pushSend.id &&
      e.body.deviceId === '00000000-0000-0000-0000-000000000000',
    'SyncSendUpdate on anonymous access',
  );
  await api(`/api/sends/${pushSend.id}`, { method: 'DELETE', token });
  await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 14 && e.body.payload?.id === pushSend.id,
    'SyncSendDelete',
  );

  // Login-with-device emits AuthRequest (15) on create and AuthRequestResponse (16) on approval.
  const pushAuthReq = await api('/api/auth-requests/', {
    headers: { 'device-type': '10' },
    json: {
      email,
      deviceIdentifier: webDeviceId,
      accessCode: randomBytes(16).toString('base64'),
      publicKey: 'cHVzaC1wdWIta2V5',
    },
  });
  const { match: authReqPush } = await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 15 && e.body.payload?.id === pushAuthReq.id,
    'AuthRequest push',
  );
  assert.equal(authReqPush.body.identifier, webDeviceId);
  assert.equal(typeof authReqPush.body.deviceId, 'string');
  await api(`/api/auth-requests/${pushAuthReq.id}`, {
    method: 'PUT',
    token,
    json: {
      deviceIdentifier: mobileDeviceId,
      key: '2.push-approved-key',
      requestApproved: true,
    },
  });
  const { match: authRespPush } = await waitForPushEvent(
    (e) => e.path === '/push/send' && e.body.type === 16 && e.body.payload?.id === pushAuthReq.id,
    'AuthRequestResponse push',
  );
  assert.equal(authRespPush.body.deviceId, pushUuid);
  assert.equal(authRespPush.body.identifier, mobileDeviceId);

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

    const expectNotification = async (expectedType, expectedId, expectedContextId = deviceIdentifier) => {
      const msg = decodeSignalRMsgPack(await nextFrame());
      assert.equal(msg[0], 1);
      assert.equal(msg[3], 'ReceiveMessage');
      const arg = msg[4][0];
      assert.equal(arg.Type, expectedType);
      assert.equal(arg.Payload.Id, expectedId);
      assert.equal(arg.Payload.UserId, profileId);
      assert.equal(arg.ContextId, expectedContextId);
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

    const wsSend = await api('/api/sends', {
      token,
      json: {
        type: 0,
        name: '2.ws-send',
        key: '2.ws-send-key',
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        disabled: false,
        text: { text: '2.ws-body', hidden: false },
      },
    });
    await expectNotification(12, wsSend.id, null); // SyncSendCreate
    await api(`/api/sends/${wsSend.id}`, {
      method: 'PUT',
      token,
      json: {
        type: 0,
        name: '2.ws-send-updated',
        key: '2.ws-send-key',
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        disabled: false,
        text: { text: '2.ws-body-2', hidden: false },
      },
    });
    await expectNotification(13, wsSend.id, null); // SyncSendUpdate
    await api(`/api/sends/${wsSend.id}`, { method: 'DELETE', token });
    await expectNotification(14, wsSend.id, null); // SyncSendDelete
  } finally {
    const closed = new Promise((resolve) => ws.addEventListener('close', resolve, { once: true }));
    ws.close(1000, 'done');
    await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 1000))]);
  }
}

async function openSignalRWs(wsUrl, { sendHandshake = true } = {}) {
  const ws = new WebSocket(wsUrl);
  ws.binaryType = 'arraybuffer';
  const queue = [];
  let waiter = null;
  ws.addEventListener('message', (ev) => {
    const bytes = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : Buffer.from(String(ev.data));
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
  const handshake = async () => {
    ws.send('{"protocol":"messagepack","version":1}\x1e');
    const ack = await nextFrame();
    assert.deepEqual(Buffer.from(ack), Buffer.from('{}\x1e'));
  };
  if (sendHandshake) await handshake();
  const waitForClose = (ms = 5000) =>
    ws.readyState === WebSocket.CLOSED
      ? Promise.resolve()
      : new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('Timed out waiting for WebSocket close')), ms);
          ws.addEventListener(
            'close',
            () => {
              clearTimeout(timer);
              resolve();
            },
            { once: true },
          );
        });
  const close = async () => {
    if (ws.readyState === WebSocket.CLOSED) return;
    const closed = new Promise((resolve) => ws.addEventListener('close', resolve, { once: true }));
    ws.close(1000, 'done');
    await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 1000))]);
  };
  return { ws, nextFrame, handshake, waitForClose, close };
}

async function loginWithDevice(masterPasswordHash, token, profileId, deviceIdentifier) {
  step('login with device (auth-requests, anonymous-hub, approval, single-use login and denial)');

  // Anonymous hub rejects missing, invalid, unknown, and user-UUID tokens
  assert.equal((await apiRaw('/notifications/anonymous-hub')).status, 401);
  assert.equal((await apiRaw('/notifications/anonymous-hub?Token=not-a-uuid')).status, 401);
  assert.equal((await apiRaw(`/notifications/anonymous-hub?Token=${randomUUID()}`)).status, 401);
  assert.equal((await apiRaw(`/notifications/anonymous-hub?Token=${profileId}`)).status, 401);

  // Unknown device, mismatched Device-Type, and oversized fields are rejected
  const badDeviceReq = await apiRaw('/api/auth-requests/', {
    headers: { 'device-type': '10' },
    json: { email, deviceIdentifier: randomUUID(), accessCode: 'code', publicKey: 'cHVi' },
  });
  assert.equal(badDeviceReq.status, 400);
  const wrongTypeReq = await apiRaw('/api/auth-requests/', {
    headers: { 'device-type': '9' },
    json: { email, deviceIdentifier, accessCode: 'code', publicKey: 'cHVi' },
  });
  assert.equal(wrongTypeReq.status, 400);
  const bigCodeReq = await apiRaw('/api/auth-requests/', {
    headers: { 'device-type': '10' },
    json: { email, deviceIdentifier, accessCode: 'a'.repeat(300), publicKey: 'cHVi' },
  });
  assert.equal(bigCodeReq.status, 400);
  const bigPubKeyReq = await apiRaw('/api/auth-requests/', {
    headers: { 'device-type': '10' },
    json: { email, deviceIdentifier, accessCode: 'code', publicKey: 'a'.repeat(5000) },
  });
  assert.equal(bigPubKeyReq.status, 400);

  // Log in a distinct approving device (Chrome, type 9) while `deviceIdentifier` (Firefox, type 10) requests login.
  const approverDeviceId = randomUUID();
  const approverLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '9',
      deviceIdentifier: approverDeviceId,
      deviceName: 'e2e-approver',
    },
  });
  const approverToken = approverLogin.access_token;

  // Register a second user to verify cross-user isolation on GET/PUT /api/auth-requests/{id} and /connect/token.
  const otherEmail = `e2e-other-${randomUUID()}@example.com`;
  const otherHash = Buffer.from(randomBytes(32)).toString('base64');
  const otherRegTok = await api('/identity/accounts/register/send-verification-email', {
    json: { email: otherEmail, name: 'Other' },
  });
  await api('/identity/accounts/register/finish', {
    json: {
      email: otherEmail,
      emailVerificationToken: otherRegTok,
      masterPasswordHash: otherHash,
      masterPasswordHint: null,
      userSymmetricKey: '2.other-sym-key',
      userAsymmetricKeys: { publicKey: 'cHVi', encryptedPrivateKey: '2.priv' },
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
    },
  });
  const otherDeviceId = randomUUID();
  const otherToken = (
    await api('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: otherEmail,
        password: otherHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier: otherDeviceId,
        deviceName: 'e2e-other',
      },
    })
  ).access_token;

  const authWs = await openSignalRWs(`${BASE_URL.replace(/^http/, 'ws')}/notifications/hub?access_token=${encodeURIComponent(approverToken)}`);
  let anonWs;
  let fastAnonWs;
  let winBWs;
  let denyAnonWs;
  try {
    const accessCode = randomBytes(24).toString('base64');
    const publicKey = Buffer.from('test-ephemeral-public-key').toString('base64');
    const created = await api('/api/auth-requests/', {
      headers: { 'device-type': '10' },
      json: { email, deviceIdentifier, accessCode, publicKey },
    });
    assert.equal(created.object, 'auth-request');
    assert.equal(created.publicKey, publicKey);
    assert.equal(created.requestDeviceType, 'Firefox');
    assert.equal(created.requestDeviceTypeValue, 10);
    assert.equal(created.requestDeviceIdentifier, deviceIdentifier);
    assert.equal(created.requestApproved, false);
    assert.equal(created.key, null);

    // Approving device receives AuthRequest (15) on /notifications/hub
    const reqNotice = decodeSignalRMsgPack(await authWs.nextFrame());
    assert.equal(reqNotice[3], 'ReceiveMessage');
    assert.equal(reqNotice[4][0].Type, 15);
    assert.equal(reqNotice[4][0].ContextId, deviceIdentifier);
    assert.equal(reqNotice[4][0].Payload.Id, created.id);
    assert.equal(reqNotice[4][0].Payload.UserId, profileId);

    // Retrying the identical create payload is idempotent and returns the same pending request
    const retriedCreate = await api('/api/auth-requests/', {
      headers: { 'device-type': '10' },
      json: { email, deviceIdentifier, accessCode, publicKey },
    });
    assert.equal(retriedCreate.id, created.id);

    // Cross-user GET and PUT on another user's auth request are rejected
    assert.equal((await apiRaw(`/api/auth-requests/${created.id}`, { token: otherToken })).status, 400);
    assert.equal(
      (
        await apiRaw(`/api/auth-requests/${created.id}`, {
          method: 'PUT',
          token: otherToken,
          json: { deviceIdentifier: otherDeviceId, key: '2.hijack', requestApproved: true },
        })
      ).status,
      400,
    );

    // GET /api/devices populates devicePendingAuthRequest, and pending lists include the request
    const devicesPending = await api('/api/devices', { token: approverToken });
    const myDev = devicesPending.data.find((d) => d.identifier === deviceIdentifier);
    assert.ok(myDev?.devicePendingAuthRequest);
    assert.equal(myDev.devicePendingAuthRequest.id, created.id);

    const pendingList = await api('/api/auth-requests/pending', { token: approverToken });
    assert.ok(pendingList.data.some((r) => r.id === created.id));
    const legacyList = await api('/api/auth-requests/', { token: approverToken });
    assert.ok(legacyList.data.some((r) => r.id === created.id));

    const fetched = await api(`/api/auth-requests/${created.id}`, { token: approverToken });
    assert.equal(fetched.id, created.id);
    assert.equal(fetched.requestApproved, null);

    // Response polling validates access code and device type
    assert.equal((await apiRaw(`/api/auth-requests/${created.id}/response?code=wrong`, { headers: { 'device-type': '10' } })).status, 400);
    const pendingResp = await api(`/api/auth-requests/${created.id}/response?code=${encodeURIComponent(accessCode)}`, {
      headers: { 'device-type': '10' },
    });
    assert.equal(pendingResp.requestApproved, null);

    // Anti-enumeration: unknown email, unknown authRequest, wrong owner, and unapproved request all
    // return the exact same error message on /identity/connect/token.
    const authReqLogin = (overrides) =>
      apiRaw('/identity/connect/token', {
        form: {
          grant_type: 'password',
          username: email,
          password: accessCode,
          authRequest: created.id,
          scope: 'api offline_access',
          client_id: 'web',
          deviceType: '10',
          deviceIdentifier,
          deviceName: 'e2e',
          ...overrides,
        },
      });
    const unknownEmailLogin = await authReqLogin({ username: `nobody-${randomUUID()}@example.com` });
    const unknownReqLogin = await authReqLogin({ authRequest: randomUUID() });
    const foreignOwnerLogin = await authReqLogin({ username: otherEmail, deviceIdentifier: otherDeviceId });
    const unapprovedLogin = await authReqLogin({});
    for (const res of [unknownEmailLogin, unknownReqLogin, foreignOwnerLogin, unapprovedLogin]) {
      assert.equal(res.status, 400);
      assert.equal(JSON.parse(res.text).message, 'Username or access code is incorrect. Try again');
      assert.equal(res.text, unapprovedLogin.text);
    }

    // Mismatched approving deviceIdentifier and oversized key/masterPasswordHash are rejected on PUT
    assert.equal(
      (
        await apiRaw(`/api/auth-requests/${created.id}`, {
          method: 'PUT',
          token: approverToken,
          json: { deviceIdentifier, key: '2.wrong-approver-dev', requestApproved: true },
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await apiRaw(`/api/auth-requests/${created.id}`, {
          method: 'PUT',
          token: approverToken,
          json: { deviceIdentifier: approverDeviceId, key: 'a'.repeat(5000), requestApproved: true },
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await apiRaw(`/api/auth-requests/${created.id}`, {
          method: 'PUT',
          token: approverToken,
          json: {
            deviceIdentifier: approverDeviceId,
            key: '2.ok',
            masterPasswordHash: 'a'.repeat(2500),
            requestApproved: true,
          },
        })
      ).status,
      400,
    );

    // Connect requesting device to /notifications/anonymous-hub?Token=<id> (capital T like Web Vault)
    assert.equal((await apiRaw(`/notifications/anonymous-hub?Token=${created.id}`)).status, 426);
    anonWs = await openSignalRWs(`${BASE_URL.replace(/^http/, 'ws')}/notifications/anonymous-hub?Token=${created.id}`);

    // Approve the request from the distinct approving device
    const approved = await api(`/api/auth-requests/${created.id}`, {
      method: 'PUT',
      token: approverToken,
      json: {
        deviceIdentifier: approverDeviceId,
        key: '2.rsa-wrapped-user-key',
        masterPasswordHash: null,
        requestApproved: true,
      },
    });
    assert.equal(approved.requestApproved, true);
    assert.equal(approved.key, '2.rsa-wrapped-user-key');
    assert.ok(approved.responseDate);

    // Anonymous hub receives AuthRequestResponseRecieved (Type 16)
    const anonMsg = decodeSignalRMsgPack(await anonWs.nextFrame());
    assert.equal(anonMsg[3], 'AuthRequestResponseRecieved');
    assert.equal(anonMsg[4][0].Type, 16);
    assert.equal(anonMsg[4][0].UserId, profileId);
    assert.equal(anonMsg[4][0].Payload.Id, created.id);
    assert.equal(anonMsg[4][0].Payload.UserId, profileId);

    // Authenticated hub receives AuthRequestResponse (Type 16) with approving device as ContextId
    const authRespMsg = decodeSignalRMsgPack(await authWs.nextFrame());
    assert.equal(authRespMsg[3], 'ReceiveMessage');
    assert.equal(authRespMsg[4][0].Type, 16);
    assert.equal(authRespMsg[4][0].ContextId, approverDeviceId);
    assert.equal(authRespMsg[4][0].Payload.Id, created.id);

    // Re-approving an already answered request fails, and retrying create with the same accessCode is rejected
    const doubleApprove = await apiRaw(`/api/auth-requests/${created.id}`, {
      method: 'PUT',
      token: approverToken,
      json: { deviceIdentifier: approverDeviceId, key: '2.other', requestApproved: true },
    });
    assert.equal(doubleApprove.status, 400);
    const lateRetryCreate = await apiRaw('/api/auth-requests/', {
      headers: { 'device-type': '10' },
      json: { email, deviceIdentifier, accessCode, publicKey },
    });
    assert.equal(lateRetryCreate.status, 400);

    // Fast-approve race: connecting to anonymous-hub AFTER approval still delivers AuthRequestResponseRecieved
    fastAnonWs = await openSignalRWs(`${BASE_URL.replace(/^http/, 'ws')}/notifications/anonymous-hub?Token=${created.id}`);
    const immediateMsg = decodeSignalRMsgPack(await fastAnonWs.nextFrame());
    assert.equal(immediateMsg[3], 'AuthRequestResponseRecieved');
    assert.equal(immediateMsg[4][0].Type, 16);
    assert.equal(immediateMsg[4][0].Payload.Id, created.id);

    // Pre-handshake race (Window B): WS upgraded before PUT approval, SignalR handshake sent AFTER PUT
    const winBCode = randomBytes(16).toString('base64');
    const winB = await api('/api/auth-requests/', {
      headers: { 'device-type': '10' },
      json: { email, deviceIdentifier, accessCode: winBCode, publicKey },
    });
    await authWs.nextFrame(); // consume AuthRequest (15)
    winBWs = await openSignalRWs(`${BASE_URL.replace(/^http/, 'ws')}/notifications/anonymous-hub?Token=${winB.id}`, {
      sendHandshake: false,
    });
    await api(`/api/auth-requests/${winB.id}`, {
      method: 'PUT',
      token: approverToken,
      json: { deviceIdentifier: approverDeviceId, key: '2.win-b-key', requestApproved: true },
    });
    await authWs.nextFrame(); // consume AuthRequestResponse (16)
    await winBWs.handshake();
    const winBMsg = decodeSignalRMsgPack(await winBWs.nextFrame());
    assert.equal(winBMsg[3], 'AuthRequestResponseRecieved');
    assert.equal(winBMsg[4][0].Type, 16);
    assert.equal(winBMsg[4][0].Payload.Id, winB.id);

    // Response endpoint now returns the wrapped user key; devices list clears devicePendingAuthRequest
    const approvedResp = await api(`/api/auth-requests/${created.id}/response?code=${encodeURIComponent(accessCode)}`, {
      headers: { 'device-type': '10' },
    });
    assert.equal(approvedResp.requestApproved, true);
    assert.equal(approvedResp.key, '2.rsa-wrapped-user-key');

    const devicesAfter = await api('/api/devices', { token: approverToken });
    assert.equal(devicesAfter.data.find((d) => d.identifier === deviceIdentifier)?.devicePendingAuthRequest, null);

    // Redeem the approved auth request at /identity/connect/token (wrong code and mismatched deviceIdentifier fail)
    const wrongCodeLogin = await authReqLogin({ password: 'wrong-access-code' });
    assert.equal(wrongCodeLogin.status, 400);
    const wrongDeviceLogin = await authReqLogin({ deviceIdentifier: approverDeviceId, deviceType: '9' });
    assert.equal(wrongDeviceLogin.status, 400);

    const authLogin = await api('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: accessCode,
        authRequest: created.id,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier,
        deviceName: 'e2e',
      },
    });
    assert.ok(authLogin.access_token && authLogin.refresh_token);
    const me = await api('/api/accounts/profile', { token: authLogin.access_token });
    assert.equal(me.id, profileId);

    // Redemption closes open anonymous WS, scrubs wrapped keys, blocks /response, and prevents replay
    await anonWs.waitForClose();
    await fastAnonWs.waitForClose();
    assert.equal((await apiRaw(`/api/auth-requests/${created.id}/response?code=${encodeURIComponent(accessCode)}`, { headers: { 'device-type': '10' } })).status, 400);
    const afterRedeem = await api(`/api/auth-requests/${created.id}`, { token: approverToken });
    assert.equal(afterRedeem.key, null);
    assert.equal(afterRedeem.masterPasswordHash, null);

    const replayLogin = await authReqLogin({});
    assert.equal(replayLogin.status, 400);
    assert.equal((await apiRaw(`/notifications/anonymous-hub?Token=${created.id}`)).status, 401);

    // Deny flow deletes the request cleanly, returns requestApproved: false, and closes open anonymous WS
    const denyCode = randomBytes(16).toString('base64');
    const toDeny = await api('/api/auth-requests', {
      headers: { 'device-type': '10' },
      json: { email, deviceIdentifier, accessCode: denyCode, publicKey },
    });
    await authWs.nextFrame(); // consume AuthRequest (15)
    denyAnonWs = await openSignalRWs(`${BASE_URL.replace(/^http/, 'ws')}/notifications/anonymous-hub?Token=${toDeny.id}`);
    const denied = await api(`/api/auth-requests/${toDeny.id}`, {
      method: 'PUT',
      token: approverToken,
      json: { deviceIdentifier: approverDeviceId, key: null, requestApproved: false },
    });
    assert.equal(denied.requestApproved, false);
    assert.ok(denied.responseDate);
    await denyAnonWs.waitForClose();
    assert.equal((await apiRaw(`/api/auth-requests/${toDeny.id}`, { token: approverToken })).status, 400);
    assert.equal((await apiRaw(`/api/auth-requests/${toDeny.id}/response?code=${encodeURIComponent(denyCode)}`, { headers: { 'device-type': '10' } })).status, 400);
  } finally {
    if (denyAnonWs) await denyAnonWs.close();
    if (winBWs) await winBWs.close();
    if (fastAnonWs) await fastAnonWs.close();
    if (anonWs) await anonWs.close();
    await authWs.close();
    await apiRaw('/api/accounts/delete', { token: otherToken, json: { masterPasswordHash: otherHash } });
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
  const bw = (args, extraEnv = {}) =>
    execFileSync(process.execPath, [bwJs, ...args], {
      encoding: 'utf8',
      env: { ...env, ...extraEnv },
      stdio: ['ignore', 'pipe', 'inherit'],
    }).trim();
  return { bw, cleanup: () => rmSync(appData, { recursive: true, force: true }) };
}

async function cli() {
  const { bw, cleanup } = bitwardenCli();
  try {
    step(`Bitwarden CLI ${CLI_VERSION}: log in`);
    bw(['config', 'server', BASE_URL]);
    await pacePasswordGrant();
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

    if (HAS_R2) {
      step('Bitwarden CLI: upload, download and delete an attachment');
      const attTmpDir = mkdtempSync(join(tmpdir(), 'vwcf-e2e-att-'));
      try {
        const srcFile = join(attTmpDir, 'secret.txt');
        const dstFile = join(attTmpDir, 'downloaded.txt');
        const secretContent = `vwcf-cli-attachment-${randomUUID()}`;
        writeFileSync(srcFile, secretContent, 'utf8');
        const itemWithAtt = JSON.parse(bw(['create', 'attachment', '--file', srcFile, '--itemid', item.id, ...s]));
        assert.equal(itemWithAtt.attachments.length, 1);
        const attId = itemWithAtt.attachments[0].id;
        bw(['get', 'attachment', 'secret.txt', '--itemid', item.id, '--output', dstFile, ...s]);
        assert.equal(readFileSync(dstFile, 'utf8'), secretContent);
        bw(['delete', 'attachment', attId, '--itemid', item.id, ...s]);
        bw(['sync', '--force', ...s]);
        const itemAfterAttDel = JSON.parse(bw(['get', 'item', item.id, ...s]));
        assert.equal(itemAfterAttDel.attachments?.length ?? 0, 0);
      } finally {
        rmSync(attTmpDir, { recursive: true, force: true });
      }
    }

    step('Bitwarden CLI: create, receive, list and delete a Text Send');
    const cliTextSend = JSON.parse(
      bw([
        'send',
        'create',
        encode({
          type: 0,
          name: 'CLI E2E Text Send',
          text: { text: 'Hello from Bitwarden CLI', hidden: false },
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
        ...s,
      ]),
    );
    assert.equal(cliTextSend.name, 'CLI E2E Text Send');
    assert.equal(cliTextSend.text.text, 'Hello from Bitwarden CLI');
    assert.equal(bw(['send', 'receive', cliTextSend.accessUrl]), 'Hello from Bitwarden CLI');
    const cliSends = JSON.parse(bw(['send', 'list', ...s]));
    assert.ok(cliSends.some((x) => x.id === cliTextSend.id));
    bw(['send', 'delete', cliTextSend.id, ...s]);

    if (HAS_R2) {
      step('Bitwarden CLI: create, receive and delete a File Send');
      const sendTmpDir = mkdtempSync(join(tmpdir(), 'vwcf-e2e-send-'));
      try {
        const sendSrc = join(sendTmpDir, 'send-file.txt');
        const sendDst = join(sendTmpDir, 'received-file.txt');
        const sendContent = `vwcf-cli-send-${randomUUID()}`;
        writeFileSync(sendSrc, sendContent, 'utf8');
        const cliFileSend = JSON.parse(
          bw(['send', '-f', '--name', 'CLI E2E File Send', '--fullObject', sendSrc, ...s]),
        );
        assert.equal(cliFileSend.name, 'CLI E2E File Send');
        assert.ok(cliFileSend.file?.id);
        bw(['send', 'receive', cliFileSend.accessUrl, '--output', sendDst]);
        assert.equal(readFileSync(sendDst, 'utf8'), sendContent);
        bw(['send', 'delete', cliFileSend.id, ...s]);
      } finally {
        rmSync(sendTmpDir, { recursive: true, force: true });
      }
    }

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

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.toUpperCase().replace(/=+$/g, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base32 char: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function generateTotp(base32Secret, unixSec) {
  const key = base32Decode(base32Secret);
  const counter = BigInt(Math.floor(unixSec / 30));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(counter, 0);
  const hmac = createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;
  return String(code).padStart(6, '0');
}

function cborHead(major, len) {
  const prefix = major << 5;
  if (len < 24) return Buffer.from([prefix | len]);
  if (len < 256) return Buffer.from([prefix | 24, len]);
  if (len < 65536) {
    const b = Buffer.alloc(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(len, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = prefix | 26;
  b.writeUInt32BE(len, 1);
  return b;
}

function cborEncode(val) {
  if (typeof val === 'number') {
    return val >= 0 ? cborHead(0, val) : cborHead(1, -1 - val);
  }
  if (Buffer.isBuffer(val)) {
    return Buffer.concat([cborHead(2, val.length), val]);
  }
  if (typeof val === 'string') {
    const b = Buffer.from(val, 'utf8');
    return Buffer.concat([cborHead(3, b.length), b]);
  }
  if (val instanceof Map) {
    const chunks = [cborHead(5, val.size)];
    for (const [k, v] of val.entries()) {
      chunks.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(chunks);
  }
  throw new Error(`Unsupported CBOR type: ${typeof val}`);
}

function createSyntheticWebauthnCredential(rpId, origin, challengeB64Url, keyPair, credId, counter = 1) {
  const jwk = keyPair.publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');

  const coseKey = cborEncode(
    new Map([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]),
  );

  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const flags = Buffer.from([0x41]); // UP (0x01) | AT (0x40)
  const signCount = Buffer.alloc(4);
  signCount.writeUInt32BE(counter, 0);
  const aaguid = Buffer.alloc(16);
  const credIdLen = Buffer.alloc(2);
  credIdLen.writeUInt16BE(credId.length, 0);
  const authData = Buffer.concat([rpIdHash, flags, signCount, aaguid, credIdLen, credId, coseKey]);

  const attObj = cborEncode(
    new Map([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ]),
  );

  const clientDataJson = Buffer.from(
    JSON.stringify({
      type: 'webauthn.create',
      challenge: challengeB64Url,
      origin,
      crossOrigin: false,
    }),
    'utf8',
  );

  return {
    id: credId.toString('base64url'),
    rawId: credId.toString('base64url'),
    type: 'public-key',
    response: {
      AttestationObject: attObj.toString('base64url'),
      clientDataJson: clientDataJson.toString('base64url'),
    },
  };
}

function createSyntheticWebauthnAssertion(rpId, origin, challengeB64Url, keyPair, credId, counter = 2) {
  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const flags = Buffer.from([0x01]); // UP (0x01)
  const signCount = Buffer.alloc(4);
  signCount.writeUInt32BE(counter, 0);
  const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);

  const clientDataJson = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64Url,
      origin,
      crossOrigin: false,
    }),
    'utf8',
  );
  const clientDataHash = createHash('sha256').update(clientDataJson).digest();
  const signer = createSign('sha256');
  signer.update(Buffer.concat([authenticatorData, clientDataHash]));
  const signature = signer.sign(keyPair.privateKey);

  return {
    id: credId.toString('base64url'),
    rawId: credId.toString('base64url'),
    type: 'public-key',
    extensions: {},
    response: {
      authenticatorData: authenticatorData.toString('base64url'),
      clientDataJson: clientDataJson.toString('base64url'),
      signature: signature.toString('base64url'),
      userHandle: null,
    },
  };
}

async function twoFactor(masterPasswordHash) {
  step('two-step login: TOTP, Remember device, WebAuthn (FIDO2), YubiKey OTP, Duo checks, Login-with-Device + 2FA, and Recovery code');

  const webDeviceId = randomUUID();
  const baseLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  let token = baseLogin.access_token;

  // Device verification settings dummy endpoint matches upstream
  const devVerSettings = await api('/api/two-factor/get-device-verification-settings', { token });
  assert.equal(devVerSettings.isDeviceVerificationSectionEnabled, false);
  assert.equal(devVerSettings.unknownDeviceVerificationEnabled, false);
  assert.equal(devVerSettings.object, 'deviceVerificationSettings');

  // Verify web-vault CSS leaves WebAuthn (.providers-2fa-7) visible and actively hides Email (.providers-2fa-1)
  const cssRes = await fetchBytes(`${BASE_URL}/css/vaultwarden.css`);
  assert.equal(cssRes.status, 200);
  const cssText = cssRes.buf.toString('utf8');
  const cssRules = [...cssText.matchAll(/([^{}]+)\{([^{}]+)\}/g)];
  const emailHidden = cssRules.some(
    ([, selectors, body]) =>
      selectors
        .split(',')
        .map((s) => s.trim())
        .includes('.providers-2fa-1') && /display\s*:\s*none\s*!important/i.test(body),
  );
  assert.ok(emailHidden, 'Email 2FA (.providers-2fa-1) should have display:none !important in static CSS');
  assert.ok(!cssText.includes('.providers-2fa-7'), 'WebAuthn 2FA should be visible in static CSS');

  // 1. Authenticator (TOTP) setup + replay guard + Remember Device + Bitwarden CLI 2FA login
  // Wrong password rejected on get-authenticator
  const badPwAuth = await apiRaw('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash: 'wrong-hash' },
  });
  assert.equal(badPwAuth.status, 400);

  const authSetup = await api('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(authSetup.authenticator.enabled, false);
  assert.equal(authSetup.authenticator.key.length, 32);
  assert.ok(authSetup.userVerificationToken);

  // Start a second concurrent setup flow before activating the first; submitting it afterwards must fail.
  const staleAuthSetup = await api('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(staleAuthSetup.authenticator.enabled, false);
  assert.notEqual(staleAuthSetup.authenticator.key, authSetup.authenticator.key);

  const totpKey = authSetup.authenticator.key;

  // Reserve 4 remote pacing slots BEFORE sampling TOTP time so remote pacing never sleeps mid-window.
  await pacePasswordGrant(4);
  const secInStep = Math.floor(Date.now() / 1000) % 30;
  if (secInStep >= 25) {
    await new Promise((r) => setTimeout(r, (30 - secInStep) * 1000 + 250));
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const currStep = Math.floor(nowSec / 30);
  const codePrev = generateTotp(totpKey, (currStep - 1) * 30);
  const codeCurr = generateTotp(totpKey, currStep * 30);
  const codeNext = generateTotp(totpKey, (currStep + 1) * 30);
  const validCodes = new Set([codePrev, codeCurr, codeNext]);
  let invalidTotp = '000000';
  while (validCodes.has(invalidTotp)) {
    invalidTotp = String((Number(invalidTotp) + 1) % 1_000_000).padStart(6, '0');
  }

  // Invalid TOTP code rejected during activation
  const badActivate = await apiRaw('/api/two-factor/authenticator', {
    token,
    json: { key: totpKey, token: invalidTotp, userVerificationToken: authSetup.userVerificationToken },
  });
  assert.equal(badActivate.status, 400);

  // Activate TOTP with T-1 step (valid with default ±1 drift)
  const activated = await api('/api/two-factor/authenticator', {
    token,
    json: { key: totpKey, token: codePrev, userVerificationToken: authSetup.userVerificationToken },
  });
  assert.equal(activated.authenticator.enabled, true);
  assert.equal(activated.authenticator.key, totpKey);

  // Stale concurrent setup with a different key must be rejected instead of advancing the active key
  const staleActivate = await apiRaw('/api/two-factor/authenticator', {
    token,
    json: {
      key: staleAuthSetup.authenticator.key,
      token: generateTotp(staleAuthSetup.authenticator.key, currStep * 30),
      userVerificationToken: staleAuthSetup.userVerificationToken,
    },
  });
  assert.equal(staleActivate.status, 400);
  const authCheckAfterStale = await api('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(authCheckAfterStale.authenticator.key, totpKey);

  // Provider list and profile reflect 2FA enabled
  const tfList = await api('/api/two-factor', { token });
  assert.equal(tfList.data.length, 1);
  assert.equal(tfList.data[0].type, 0);
  assert.equal(tfList.data[0].enabled, true);
  const profileWith2fa = await api('/api/accounts/profile', { token });
  assert.equal(profileWith2fa.twoFactorEnabled, true);

  // Recovery code was auto-generated
  const recoverResp = await api('/api/two-factor/get-recover', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(recoverResp.object, 'twoFactorRecover');
  assert.equal(recoverResp.code.length, 32);
  const recoveryCode = recoverResp.code;

  // Password login without 2FA returns 400 with TwoFactorProviders: ["0"]
  const promptRes = await apiRaw('/identity/connect/token', {
    skipPace: true,
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  assert.equal(promptRes.status, 400);
  const promptBody = JSON.parse(promptRes.text);
  assert.equal(promptBody.error, 'invalid_grant');
  assert.deepEqual(promptBody.TwoFactorProviders, ['0']);
  assert.equal(promptBody.TwoFactorProviders2['0'], null);

  // Replaying the T-1 code used during activation must fail
  const replayPrev = await apiRaw('/identity/connect/token', {
    skipPace: true,
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '0',
      twoFactorToken: codePrev,
    },
  });
  assert.equal(replayPrev.status, 400);

  // Login with current TOTP step + twoFactorRemember=1 succeeds and returns TwoFactorToken
  const totpLogin = await api('/identity/connect/token', {
    skipPace: true,
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '0',
      twoFactorToken: codeCurr,
      twoFactorRemember: '1',
    },
  });
  assert.ok(totpLogin.access_token);
  assert.ok(totpLogin.TwoFactorToken, 'twoFactorRemember=1 must return TwoFactorToken');
  const rememberToken = totpLogin.TwoFactorToken;
  token = totpLogin.access_token;
  const totpLastUsedStep = currStep;

  // Replaying codeCurr immediately must fail
  const replayCurr = await apiRaw('/identity/connect/token', {
    skipPace: true,
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '0',
      twoFactorToken: codeCurr,
    },
  });
  assert.equal(replayCurr.status, 400);

  // Remember token works on the same device without TOTP
  const rememberLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '5',
      twoFactorToken: rememberToken,
    },
  });
  assert.ok(rememberLogin.access_token);
  token = rememberLogin.access_token;

  // Remember token must NOT work on a different device
  const rememberOtherDevice = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'e2e-other-device',
      twoFactorProvider: '5',
      twoFactorToken: rememberToken,
    },
  });
  assert.equal(rememberOtherDevice.status, 400);
  assert.deepEqual(JSON.parse(rememberOtherDevice.text).TwoFactorProviders, ['0']);

  // Official Bitwarden CLI login with TOTP (--method 0 --code <fresh unused step>)
  {
    const { bw, cleanup } = bitwardenCli();
    try {
      step('Bitwarden CLI: log in with TOTP two-step login');
      bw(['config', 'server', BASE_URL]);
      await pacePasswordGrant();
      const cliStep = Math.max(Math.floor(Date.now() / 1000 / 30), totpLastUsedStep + 1);
      while (cliStep > Math.floor(Date.now() / 1000 / 30) + 1) {
        await new Promise((r) => setTimeout(r, 1000));
      }
      const cliCode = generateTotp(totpKey, cliStep * 30);
      const cliSession = bw(['login', email, password, '--method', '0', '--code', cliCode, '--raw']);
      assert.ok(cliSession.length > 0);
      bw(['sync', '--force', '--session', cliSession]);
    } finally {
      cleanup();
    }
  }

  // API key login bypasses TOTP 2FA and works with official Bitwarden CLI (`bw login --apikey`)
  {
    const tfProfile = await api('/api/accounts/profile', { token });
    const tfApiKey = await api('/api/accounts/api-key', { token, json: { masterPasswordHash } });
    const apiKey2faLogin = await api('/identity/connect/token', {
      form: {
        grant_type: 'client_credentials',
        client_id: `user.${tfProfile.id}`,
        client_secret: tfApiKey.apiKey,
        scope: 'api',
        deviceIdentifier: randomUUID(),
        deviceName: 'e2e-apikey-2fa',
        deviceType: '10',
      },
    });
    assert.ok(apiKey2faLogin.access_token);
    assert.equal(apiKey2faLogin.refresh_token, undefined);

    const { bw, cleanup } = bitwardenCli();
    try {
      step('Bitwarden CLI: log in with API key while TOTP 2FA is enabled');
      bw(['config', 'server', BASE_URL]);
      await pacePasswordGrant();
      bw(['login', '--apikey'], {
        BW_CLIENTID: `user.${tfProfile.id}`,
        BW_CLIENTSECRET: tfApiKey.apiKey,
      });
      const cliSession = bw(['unlock', '--passwordenv', 'BW_PASSWORD', '--raw'], { BW_PASSWORD: password });
      assert.ok(cliSession.length > 0);
      bw(['sync', '--force', '--session', cliSession]);
      const cliItems = JSON.parse(bw(['list', 'items', '--session', cliSession]));
      assert.ok(Array.isArray(cliItems));
    } finally {
      cleanup();
    }
  }

  // 2. WebAuthn (FIDO2) registration, login, replay protection, and deletion on the real wasm32 Worker
  const baseUrlObj = new URL(BASE_URL);
  const rpId = baseUrlObj.hostname;
  const rpOrigin = baseUrlObj.origin;
  const waInfo = await api('/api/two-factor/get-webauthn', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(waInfo.webAuthn.enabled, false);
  assert.deepEqual(waInfo.webAuthn.keys, []);
  assert.ok(waInfo.userVerificationToken);

  const waChallenge = await api('/api/two-factor/get-webauthn-challenge', {
    token,
    json: { userVerificationToken: waInfo.userVerificationToken },
  });
  assert.equal(waChallenge.options.status, 'ok');
  assert.equal(waChallenge.options.rp.id, rpId);
  assert.ok(waChallenge.options.challenge);

  const waKeyPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const waCredId = randomBytes(32);
  const waRegResp = createSyntheticWebauthnCredential(
    rpId,
    rpOrigin,
    waChallenge.options.challenge,
    waKeyPair,
    waCredId,
    1,
  );

  const waActivated = await api('/api/two-factor/webauthn', {
    token,
    json: {
      id: 0,
      name: 'E2E Passkey',
      deviceResponse: waRegResp,
      userVerificationToken: waInfo.userVerificationToken,
    },
  });
  assert.equal(waActivated.webAuthn.enabled, true);
  assert.equal(waActivated.webAuthn.keys.length, 1);
  assert.equal(waActivated.webAuthn.keys[0].id, 0);
  assert.equal(waActivated.webAuthn.keys[0].name, 'E2E Passkey');

  // Reusing slot id 0 fails the duplicate-slot guard, AND replaying the consumed registration
  // challenge with a fresh unused slot id 1 fails challenge replay handling.
  const waInfoAfter = await api('/api/two-factor/get-webauthn', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(waInfoAfter.webAuthn.enabled, true);
  const waDupSlot = await apiRaw('/api/two-factor/webauthn', {
    token,
    json: {
      id: 0,
      name: 'Duplicate Slot',
      deviceResponse: waRegResp,
      userVerificationToken: waInfoAfter.userVerificationToken,
    },
  });
  assert.equal(waDupSlot.status, 400);
  const waReplayReg = await apiRaw('/api/two-factor/webauthn', {
    token,
    json: {
      id: 1,
      name: 'Replayed Challenge',
      deviceResponse: waRegResp,
      userVerificationToken: waInfoAfter.userVerificationToken,
    },
  });
  assert.equal(waReplayReg.status, 400);
  assert.ok(
    waReplayReg.text.includes('challenge'),
    `expected consumed-challenge error on fresh slot replay, got: ${waReplayReg.text}`,
  );

  // Password login prompt now includes both TOTP ("0") and WebAuthn ("7") in deterministic order
  const waPromptRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  assert.equal(waPromptRes.status, 400);
  const waPromptBody = JSON.parse(waPromptRes.text);
  assert.deepEqual(waPromptBody.TwoFactorProviders, ['0', '7']);
  const waLoginChallenge = waPromptBody.TwoFactorProviders2['7'];
  assert.ok(waLoginChallenge?.challenge);
  assert.equal(waLoginChallenge.allowCredentials?.length, 1);

  const waAssertion = createSyntheticWebauthnAssertion(
    rpId,
    rpOrigin,
    waLoginChallenge.challenge,
    waKeyPair,
    waCredId,
    2,
  );
  const waLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '7',
      twoFactorToken: JSON.stringify(waAssertion),
      twoFactorRemember: '1',
    },
  });
  assert.ok(waLogin.access_token);
  assert.ok(waLogin.TwoFactorToken);
  const freshRememberToken = waLogin.TwoFactorToken;
  token = waLogin.access_token;

  // Replaying the same WebAuthn assertion must fail (challenge was single-use)
  const waReplay = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '7',
      twoFactorToken: JSON.stringify(waAssertion),
    },
  });
  assert.equal(waReplay.status, 400);

  // WebAuthn bad signature and counter rollback (clone detection) must fail
  const waBadSigPrompt = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  const waBadSigChallenge = JSON.parse(waBadSigPrompt.text).TwoFactorProviders2['7'].challenge;
  const wrongWaKeyPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const waBadSigAssertion = createSyntheticWebauthnAssertion(
    rpId,
    rpOrigin,
    waBadSigChallenge,
    wrongWaKeyPair,
    waCredId,
    3,
  );
  const waBadSigRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '7',
      twoFactorToken: JSON.stringify(waBadSigAssertion),
    },
  });
  assert.equal(waBadSigRes.status, 400);

  const waRollbackPrompt = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  const waRollbackChallenge = JSON.parse(waRollbackPrompt.text).TwoFactorProviders2['7'].challenge;
  const waRollbackAssertion = createSyntheticWebauthnAssertion(
    rpId,
    rpOrigin,
    waRollbackChallenge,
    waKeyPair,
    waCredId,
    1,
  );
  const waRollbackRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '7',
      twoFactorToken: JSON.stringify(waRollbackAssertion),
    },
  });
  assert.equal(waRollbackRes.status, 400);

  // 3. Login with Device + 2FA: approved auth request prompts 2FA without consuming the auth request
  const lwdCode = randomBytes(16).toString('base64');
  const lwdReq = await api('/api/auth-requests/', {
    headers: { 'device-type': '10' },
    json: { email, deviceIdentifier: webDeviceId, accessCode: lwdCode, publicKey: 'cHVi' },
  });
  await api(`/api/auth-requests/${lwdReq.id}`, {
    method: 'PUT',
    token,
    json: {
      deviceIdentifier: webDeviceId,
      key: '2.approved-key-2fa',
      masterPasswordHash: null,
      requestApproved: true,
    },
  });
  const lwdPrompt = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: lwdCode,
      authRequest: lwdReq.id,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  assert.equal(lwdPrompt.status, 400);
  assert.ok(JSON.parse(lwdPrompt.text).TwoFactorProviders.includes('7'));
  // Now complete the same auth request with the Remember token (proving prompt didn't consume it)
  const lwdDone = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: lwdCode,
      authRequest: lwdReq.id,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '5',
      twoFactorToken: freshRememberToken,
    },
  });
  assert.ok(lwdDone.access_token);
  token = lwdDone.access_token;

  // Register a second WebAuthn key, delete key 0 via DELETE /webauthn (clearing remembered tokens),
  // then clear the remaining key via DELETE /webauthn/all.
  const waChallenge2 = await api('/api/two-factor/get-webauthn-challenge', {
    token,
    json: { userVerificationToken: waInfoAfter.userVerificationToken },
  });
  const waKeyPair2 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const waCredId2 = randomBytes(32);
  const waRegResp2 = createSyntheticWebauthnCredential(
    rpId,
    rpOrigin,
    waChallenge2.options.challenge,
    waKeyPair2,
    waCredId2,
    1,
  );
  const waActivated2 = await api('/api/two-factor/webauthn', {
    token,
    json: {
      id: 1,
      name: 'E2E Passkey 2',
      deviceResponse: waRegResp2,
      userVerificationToken: waInfoAfter.userVerificationToken,
    },
  });
  assert.equal(waActivated2.webAuthn.keys.length, 2);

  const waInfoTwoKeys = await api('/api/two-factor/get-webauthn', {
    token,
    json: { masterPasswordHash },
  });
  const waDel = await api('/api/two-factor/webauthn', {
    method: 'DELETE',
    token,
    json: { id: 0, userVerificationToken: waInfoTwoKeys.userVerificationToken },
  });
  assert.equal(waDel.webAuthn.enabled, true);
  assert.equal(waDel.webAuthn.keys.length, 1);
  assert.equal(waDel.webAuthn.keys[0].id, 1);

  const rememberAfterDel = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '5',
      twoFactorToken: freshRememberToken,
    },
  });
  assert.equal(rememberAfterDel.status, 400);
  assert.deepEqual(JSON.parse(rememberAfterDel.text).TwoFactorProviders, ['0', '7']);

  const waInfoOneKey = await api('/api/two-factor/get-webauthn', {
    token,
    json: { masterPasswordHash },
  });
  const waDelAll = await api('/api/two-factor/webauthn/all', {
    method: 'DELETE',
    token,
    json: { userVerificationToken: waInfoOneKey.userVerificationToken },
  });
  assert.equal(waDelAll.webAuthn.enabled, false);
  assert.deepEqual(waDelAll.webAuthn.keys, []);

  // 4. YubiKey OTP end-to-end against local mock Yubico server (when configured)
  if (YUBICO_MOCK_URL) {
    const ykInfo = await api('/api/two-factor/get-yubikey', {
      token,
      json: { masterPasswordHash },
    });
    assert.equal(ykInfo.yubiKey.enabled, false);
    assert.ok(ykInfo.userVerificationToken);

    const ykId = 'cccccccccccc';
    const ykId2 = 'dddddddddddd';
    const ykOtpActivate = `${ykId}defghijklnrtuvcbdefghijklnrtuvcb`;
    const ykOtpActivate2 = `${ykId2}defghijklnrtuvcbdefghijklnrtuvcb`;
    const ykOtpLogin = `${ykId}efghijklnrtuvcbdefghijklnrtuvcbc`;

    // Non-44-char YubiKey OTPs must be rejected during activation
    const ykShort = await apiRaw('/api/two-factor/yubikey', {
      token,
      json: {
        key1: `${ykId}shortotp`,
        nfc: true,
        userVerificationToken: ykInfo.userVerificationToken,
      },
    });
    assert.equal(ykShort.status, 400);

    // Leading/trailing whitespace around a valid 44-char OTP is trimmed before extracting the 12-char ID
    const ykActivated = await api('/api/two-factor/yubikey', {
      token,
      json: {
        key1: `  ${ykOtpActivate}  `,
        key2: ykOtpActivate2,
        nfc: true,
        userVerificationToken: ykInfo.userVerificationToken,
      },
    });
    assert.equal(ykActivated.yubiKey.enabled, true);
    assert.equal(ykActivated.yubiKey.Key1, ykId);
    assert.equal(ykActivated.yubiKey.Key2, ykId2);
    assert.equal(ykActivated.yubiKey.nfc, true);

    const ykPrompt = await apiRaw('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier: webDeviceId,
        deviceName: 'e2e-2fa',
      },
    });
    assert.equal(ykPrompt.status, 400);
    const ykPromptBody = JSON.parse(ykPrompt.text);
    assert.deepEqual(ykPromptBody.TwoFactorProviders, ['0', '3']);
    assert.equal(ykPromptBody.TwoFactorProviders2['3'].Nfc, true);

    const ykLogin = await api('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier: webDeviceId,
        deviceName: 'e2e-2fa',
        twoFactorProvider: '3',
        twoFactorToken: ykOtpLogin,
        twoFactorRemember: '1',
      },
    });
    assert.ok(ykLogin.access_token);
    assert.ok(ykLogin.TwoFactorToken);
    const ykRememberToken = ykLogin.TwoFactorToken;
    token = ykLogin.access_token;

    // Replaying the same YubiKey OTP is rejected by mock server
    const ykReplay = await apiRaw('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier: webDeviceId,
        deviceName: 'e2e-2fa',
        twoFactorProvider: '3',
        twoFactorToken: ykOtpLogin,
      },
    });
    assert.equal(ykReplay.status, 400);

    // Removing one YubiKey via PUT must invalidate existing remembered-device tokens
    const ykInfoTwoKeys = await api('/api/two-factor/get-yubikey', {
      token,
      json: { masterPasswordHash },
    });
    assert.equal(ykInfoTwoKeys.yubiKey.enabled, true);
    const ykTrimmed = await api('/api/two-factor/yubikey', {
      method: 'PUT',
      token,
      json: {
        key1: ykId,
        nfc: true,
        userVerificationToken: ykInfoTwoKeys.userVerificationToken,
      },
    });
    assert.equal(ykTrimmed.yubiKey.Key1, ykId);
    assert.equal(ykTrimmed.yubiKey.Key2, undefined);

    const rememberAfterYkTrim = await apiRaw('/identity/connect/token', {
      form: {
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '10',
        deviceIdentifier: webDeviceId,
        deviceName: 'e2e-2fa',
        twoFactorProvider: '5',
        twoFactorToken: ykRememberToken,
      },
    });
    assert.equal(rememberAfterYkTrim.status, 400);

    const ykInfoAfter = await api('/api/two-factor/get-yubikey', {
      token,
      json: { masterPasswordHash },
    });
    assert.equal(ykInfoAfter.yubiKey.enabled, true);
    await api('/api/two-factor/yubikey', {
      method: 'DELETE',
      token,
      json: { userVerificationToken: ykInfoAfter.userVerificationToken },
    });
  }

  // 5. Duo get-duo and strict Duo hostname allowlist (SSRF protection)
  const duoInfo = await api('/api/two-factor/get-duo', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(duoInfo.duo.enabled, false);
  assert.ok(duoInfo.userVerificationToken);
  for (const host of [
    'https://evil.example.com/path',
    'evil.example.com',
    'internal.corp',
    'duosecurity.com',
    'api-\r\n1234.duosecurity.com',
    'api\t1234.duosecurity.com',
    'api%2d1234.duosecurity.com',
  ]) {
    const badDuoHost = await apiRaw('/api/two-factor/duo', {
      token,
      json: {
        host,
        clientId: 'DI1234',
        clientSecret: 'secret',
        userVerificationToken: duoInfo.userVerificationToken,
      },
    });
    assert.equal(badDuoHost.status, 400, `Duo host '${host}' should be rejected`);
  }

  // Disable Authenticator via DELETE /two-factor/authenticator, verify 2FA is off, then re-enable
  // a fresh authenticator key (verifying existing recoveryCode is preserved).
  const authBeforeDel = await api('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(authBeforeDel.authenticator.enabled, true);
  await api('/api/two-factor/authenticator', {
    method: 'DELETE',
    token,
    json: {
      key: authBeforeDel.authenticator.key,
      userVerificationToken: authBeforeDel.userVerificationToken,
    },
  });
  assert.deepEqual((await api('/api/two-factor', { token })).data, []);
  assert.equal((await api('/api/accounts/profile', { token })).twoFactorEnabled, false);

  const authReSetup = await api('/api/two-factor/get-authenticator', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(authReSetup.authenticator.enabled, false);
  await api('/api/two-factor/authenticator', {
    token,
    json: {
      key: authReSetup.authenticator.key,
      token: generateTotp(authReSetup.authenticator.key, Math.floor(Date.now() / 1000)),
      userVerificationToken: authReSetup.userVerificationToken,
    },
  });
  assert.equal(
    (await api('/api/two-factor/get-recover', { token, json: { masterPasswordHash } })).code,
    recoveryCode,
    're-enabling 2FA must preserve the existing recovery code',
  );

  // 6. Recovery code (with spaces & lowercase) is single-use even under concurrent logins,
  // disables all remaining 2FA providers, and clears totp_recover
  const badRecovery = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
      twoFactorProvider: '8',
      twoFactorToken: 'WRONG RECOVERY CODE',
    },
  });
  assert.equal(badRecovery.status, 400);

  const spacedRecovery = recoveryCode
    .toLowerCase()
    .match(/.{1,4}/g)
    .join(' ');
  const recoveryForm = {
    grant_type: 'password',
    username: email,
    password: masterPasswordHash,
    scope: 'api offline_access',
    client_id: 'web',
    deviceType: '10',
    deviceIdentifier: webDeviceId,
    deviceName: 'e2e-2fa',
    twoFactorProvider: '8',
    twoFactorToken: spacedRecovery,
    twoFactorRemember: '1',
  };
  await pacePasswordGrant(2);
  const [recA, recB] = await Promise.all([
    apiRaw('/identity/connect/token', { form: recoveryForm, skipPace: true }),
    apiRaw('/identity/connect/token', { form: recoveryForm, skipPace: true }),
  ]);
  const recStatuses = [recA.status, recB.status].sort((a, b) => a - b);
  assert.deepEqual(recStatuses, [200, 400], 'concurrent recovery logins must allow exactly one to succeed');
  const recoveredLogin = JSON.parse(recA.status === 200 ? recA.text : recB.text);
  assert.ok(recoveredLogin.access_token);
  assert.equal(recoveredLogin.TwoFactorToken, undefined, 'recovery disables 2FA and should not issue a remember token');
  token = recoveredLogin.access_token;

  const tfAfterRecover = await api('/api/two-factor', { token });
  assert.deepEqual(tfAfterRecover.data, []);
  const profileAfterRecover = await api('/api/accounts/profile', { token });
  assert.equal(profileAfterRecover.twoFactorEnabled, false);
  const recoverAfterRecover = await api('/api/two-factor/get-recover', {
    token,
    json: { masterPasswordHash },
  });
  assert.equal(recoverAfterRecover.code, null);

  // Plain password login works again without 2FA
  const plainAgain = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: webDeviceId,
      deviceName: 'e2e-2fa',
    },
  });
  assert.ok(plainAgain.access_token);
}

function startMockYubicoServer() {
  const key = Buffer.from(YUBICO_SECRET_KEY, 'base64');
  const seenOtps = new Set();

  const server = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname !== '/wsapi/2.0/verify') {
      res.writeHead(404).end('not found');
      return;
    }
    const id = u.searchParams.get('id') ?? '';
    const nonce = u.searchParams.get('nonce') ?? '';
    const otp = u.searchParams.get('otp') ?? '';
    const sl = u.searchParams.get('sl') ?? '';
    const h = u.searchParams.get('h') ?? '';

    const toVerify = `id=${id}&nonce=${nonce}&otp=${otp}&sl=${sl}`;
    const expectedH = createHmac('sha1', key).update(toVerify).digest('base64');
    if (id !== YUBICO_CLIENT_ID || h !== expectedH) {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('status=BAD_SIGNATURE\r\n');
      return;
    }
    if (seenOtps.has(otp)) {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('status=REPLAYED_OTP\r\n');
      return;
    }
    seenOtps.add(otp);
    const respPairs = `nonce=${nonce}&otp=${otp}&status=OK`;
    const respH = createHmac('sha1', key).update(respPairs).digest('base64');
    res
      .writeHead(200, { 'content-type': 'text/plain' })
      .end(`h=${respH}\r\nnonce=${nonce}\r\notp=${otp}\r\nstatus=OK\r\n`);
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}/wsapi/2.0/verify`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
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

function parseMockMimeMessage(raw) {
  const headerEnd = raw.indexOf('\r\n\r\n');
  const headerBlock = headerEnd === -1 ? raw : raw.slice(0, headerEnd);
  const subjectMatch = headerBlock.match(/^Subject:\s*(.+)$/im);
  const fromMatch = headerBlock.match(/^From:\s*(.+)$/im);
  const toMatch = headerBlock.match(/^To:\s*(.+)$/im);
  const decodePart = (contentType) => {
    const re = new RegExp(
      `Content-Type:\\s*${contentType};[^\\r\\n]*\\r\\nContent-Transfer-Encoding:\\s*base64\\r\\n\\r\\n([A-Za-z0-9+/=\\r\\n]+?)\\r\\n--`,
      'i',
    );
    const m = raw.match(re);
    if (!m) return '';
    return Buffer.from(m[1].replace(/\s+/g, ''), 'base64').toString('utf8');
  };
  return {
    subject: subjectMatch ? subjectMatch[1].trim() : '',
    fromHeader: fromMatch ? fromMatch[1].trim() : '',
    toHeader: toMatch ? toMatch[1].trim() : '',
    text: decodePart('text/plain'),
    html: decodePart('text/html'),
    hasLogoCid: /Content-ID:\s*<logo-gray\.png>/i.test(raw),
    hasGithubCid: /Content-ID:\s*<mail-github\.png>/i.test(raw),
    raw,
  };
}

function startMockSmtpServer() {
  const messages = [];
  const expectedAuthPlain = Buffer.from(`\0${SMTP_USER}\0${SMTP_PASS}`, 'utf8').toString('base64');

  const smtpServer = createTcpServer((socket) => {
    let buffer = '';
    let inData = false;
    let dataBuffer = '';
    let envelopeFrom = '';
    let envelopeTo = '';
    let authenticated = false;

    socket.write('220 mock-smtp.local ESMTP\r\n');

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      for (;;) {
        if (inData) {
          const endIdx = buffer.indexOf('\r\n.\r\n');
          if (endIdx === -1) return;
          dataBuffer += buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          inData = false;
          const unstuffed = dataBuffer.replace(/(^|\r\n)\.\./g, '$1.');
          messages.push({
            envelopeFrom,
            envelopeTo,
            authenticated,
            ...parseMockMimeMessage(unstuffed),
          });
          dataBuffer = '';
          socket.write('250 2.0.0 Queued\r\n');
          continue;
        }
        const lineEnd = buffer.indexOf('\r\n');
        if (lineEnd === -1) return;
        const line = buffer.slice(0, lineEnd);
        buffer = buffer.slice(lineEnd + 2);
        const upper = line.toUpperCase();

        if (upper.startsWith('EHLO ') || upper.startsWith('HELO ')) {
          socket.write('250-mock-smtp.local\r\n250 AUTH PLAIN LOGIN\r\n');
        } else if (upper.startsWith('AUTH PLAIN ')) {
          const token = line.slice('AUTH PLAIN '.length).trim();
          if (token === expectedAuthPlain) {
            authenticated = true;
            socket.write('235 2.7.0 Authentication successful\r\n');
          } else {
            socket.write('535 5.7.8 Authentication credentials invalid\r\n');
          }
        } else if (upper.startsWith('MAIL FROM:')) {
          const m = line.match(/<([^>]*)>/);
          envelopeFrom = m ? m[1] : '';
          socket.write('250 2.1.0 OK\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          const m = line.match(/<([^>]*)>/);
          envelopeTo = m ? m[1] : '';
          socket.write('250 2.1.5 OK\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          dataBuffer = '';
          socket.write('354 Start mail input; end with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 2.0.0 Bye\r\n');
          socket.end();
          return;
        } else {
          socket.write('500 Unrecognized command\r\n');
        }
      }
    });
  });

  const controlServer = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/__mock/messages') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ messages }));
      return;
    }
    if (req.method === 'POST' && req.url === '/__mock/reset') {
      messages.length = 0;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404).end('not found');
  });

  return new Promise((resolve, reject) => {
    smtpServer.on('error', reject);
    controlServer.on('error', reject);
    smtpServer.listen(0, '127.0.0.1', () => {
      const smtpPort = smtpServer.address().port;
      controlServer.listen(0, '127.0.0.1', () => {
        const controlPort = controlServer.address().port;
        resolve({
          smtpPort,
          controlUrl: `http://127.0.0.1:${controlPort}`,
          close: async () => {
            await new Promise((r) => controlServer.close(r));
            await new Promise((r) => smtpServer.close(r));
          },
        });
      });
    });
  });
}

function writeWranglerVariantConfig(dir, filename, mutate) {
  const raw = readFileSync(join(ROOT, 'wrangler.jsonc'), 'utf8');
  const json = raw.replace(/^\s*\/\/.*$/gm, '').replace(/,(\s*[}\]])/g, '$1');
  const cfg = JSON.parse(json);
  delete cfg.build;
  cfg.main = join(ROOT, cfg.main);
  if (cfg.assets?.directory) cfg.assets.directory = join(ROOT, cfg.assets.directory);
  if (Array.isArray(cfg.d1_databases)) {
    for (const db of cfg.d1_databases) {
      if (db.migrations_dir) db.migrations_dir = join(ROOT, db.migrations_dir);
    }
  }
  // Give the single-IP local e2e suite enough headroom across all login & unauthenticated checks
  // without raising the production defaults in wrangler.jsonc.
  if (Array.isArray(cfg.ratelimits)) {
    for (const rl of cfg.ratelimits) {
      if (rl.simple?.limit) rl.simple.limit = Math.max(rl.simple.limit, 200);
    }
  }
  mutate(cfg);
  const configPath = join(dir, filename);
  writeFileSync(configPath, JSON.stringify(cfg, null, 2));
  return configPath;
}

function writeR2WranglerConfig(dir) {
  return writeWranglerVariantConfig(dir, 'wrangler.r2.json', (cfg) => {
    cfg.r2_buckets = [{ binding: 'STORAGE', bucket_name: 'vwcf' }];
  });
}

// Runs the checks in a child process against a local Worker, which trusts its certificate.
async function testLocalWorker() {
  const dir = mkdtempSync(join(tmpdir(), 'vwcf-e2e-'));
  const key = join(dir, 'key.pem');
  const cert = join(dir, 'cert.pem');
  const stateNoR2 = join(dir, 'state-no-r2');
  const state = join(dir, 'state');
  const stateSmtp = join(dir, 'state-smtp');
  const stateEmailBinding = join(dir, 'state-email-binding');
  const stateAdmin = join(dir, 'state-admin');
  const vars = join(dir, '.env');
  const varsSmtp = join(dir, '.env.smtp');
  const varsEmailBinding = join(dir, '.env.email-binding');
  const varsAdmin = join(dir, '.env.admin');
  const wranglerJs = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const pushMock = await startMockPushRelay();
  const yubicoMock = await startMockYubicoServer();
  const smtpMock = await startMockSmtpServer();

  const stopWorker = (w) => {
    if (!w) return;
    if (process.platform === 'win32') execFileSync('taskkill', ['/pid', String(w.pid), '/t', '/f'], { stdio: 'ignore' });
    else w.kill();
  };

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
        `YUBICO_CLIENT_ID=${YUBICO_CLIENT_ID}`,
        `YUBICO_SECRET_KEY=${YUBICO_SECRET_KEY}`,
        `YUBICO_SERVER=${yubicoMock.url}`,
        'USER_ATTACHMENT_LIMIT=11264',
        'USER_SEND_LIMIT=1024',
        'TRASH_AUTO_DELETE_DAYS=1',
      ].join('\n') + '\n',
    );
    writeFileSync(
      varsSmtp,
      [
        `RSA_KEY=${JSON.stringify(privateKey)}`,
        `DOMAIN=https://localhost:${LOCAL_PORT}`,
        'SMTP_HOST=127.0.0.1',
        `SMTP_PORT=${smtpMock.smtpPort}`,
        'SMTP_SECURITY=off',
        `SMTP_FROM=${SMTP_FROM}`,
        'SMTP_FROM_NAME=Vaultwarden',
        `SMTP_USERNAME=${SMTP_USER}`,
        `SMTP_PASSWORD=${SMTP_PASS}`,
        'SIGNUPS_VERIFY=true',
        'INCOMPLETE_2FA_TIME_LIMIT=1',
        `ADMIN_TOKEN=${ADMIN_TOKEN}`,
      ].join('\n') + '\n',
    );
    writeFileSync(
      varsAdmin,
      [
        `RSA_KEY=${JSON.stringify(privateKey)}`,
        `DOMAIN=https://localhost:${LOCAL_PORT}`,
        `ADMIN_TOKEN=${ADMIN_TOKEN}`,
        'SIGNUPS_ALLOWED=false',
        'INVITATIONS_ALLOWED=true',
        'HIBP_API_KEY=e2e-hibp-secret-key',
        'TRASH_AUTO_DELETE_DAYS=30',
      ].join('\n') + '\n',
    );
    writeFileSync(
      varsEmailBinding,
      [
        `RSA_KEY=${JSON.stringify(privateKey)}`,
        `DOMAIN=https://localhost:${LOCAL_PORT}`,
        `SMTP_FROM=${SMTP_FROM}`,
        'SMTP_FROM_NAME=Vaultwarden',
      ].join('\n') + '\n',
    );

    const localEnv = { ...process.env, CI: 'true', NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' };
    for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
      delete localEnv[name];
    }

    const startAndRun = async ({ label, persistTo, envFile = vars, extraWranglerArgs = [], childEnv = {} }) => {
      console.log(label);
      execFileSync(process.execPath, [wranglerJs, 'd1', 'migrations', 'apply', 'DB', '--local', '--persist-to', persistTo], {
        cwd: ROOT,
        env: localEnv,
        stdio: 'ignore',
      });
      execFileSync(
        process.execPath,
        [wranglerJs, 'd1', 'execute', 'DB', '--local', '--persist-to', persistTo, '--file', join(ROOT, 'resources', 'd1-indexes.sql')],
        { cwd: ROOT, env: localEnv, stdio: 'ignore' },
      );
      worker = spawn(
        process.execPath,
        [wranglerJs, 'dev', '--port', String(LOCAL_PORT), '--ip', '127.0.0.1', '--persist-to', persistTo, '--env-file', envFile,
          '--local-protocol', 'https', '--https-key-path', key, '--https-cert-path', cert, ...extraWranglerArgs],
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
        NODE_EXTRA_CA_CERTS: cert,
        NO_PROXY: '127.0.0.1,localhost',
        no_proxy: '127.0.0.1,localhost',
        ...childEnv,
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
      } finally {
        stopWorker(worker);
        worker = null;
      }
      return workerOutput;
    };

    // 1. Validate the default committed wrangler.jsonc (no R2 bound): builds the Worker once and
    //    checks that text Sends work while file uploads fail gracefully without leaving DB orphans.
    await startAndRun({
      label: 'Starting local Worker with default wrangler.jsonc (opt-in R2 check)',
      persistTo: stateNoR2,
      childEnv: { VWCF_NO_R2_CHECK: '1' },
    });

    // 2. Run the full suite against a local Worker with R2 bound and cron trigger testing enabled.
    const r2Config = writeR2WranglerConfig(dir);
    await startAndRun({
      label: 'Starting local Worker with R2 storage and scheduled trigger enabled',
      persistTo: state,
      extraWranglerArgs: ['--config', r2Config, '--test-scheduled'],
      childEnv: {
        VWCF_LOCAL_E2E: '1',
        VWCF_PUSH_MOCK_URL: pushMock.url,
        VWCF_YUBICO_MOCK_URL: yubicoMock.url,
        VWCF_HAS_R2: '1',
        VWCF_TEST_SCHEDULED: '1',
        VWCF_TEST_LIMITS: '1',
        VWCF_PERSIST_TO: state,
      },
    });

    // 3. Test SMTP over Workers TCP sockets (`connect()`): signup verification, notifications,
    //    password hints, Email 2FA, Protected Actions OTP, email change, and account deletion recovery.
    await startAndRun({
      label: 'Starting local Worker with SMTP email sending enabled',
      persistTo: stateSmtp,
      envFile: varsSmtp,
      extraWranglerArgs: ['--config', r2Config],
      childEnv: {
        VWCF_LOCAL_E2E: '1',
        VWCF_EMAIL_SMTP_CHECK: '1',
        VWCF_SMTP_MOCK_URL: smtpMock.controlUrl,
      },
    });

    // 4. Test Cloudflare Email Service (`send_email` binding named `EMAIL`).
    const emailBindingConfig = writeWranglerVariantConfig(dir, 'wrangler.email-binding.json', (cfg) => {
      cfg.send_email = [{ name: 'EMAIL' }];
    });
    const emailBindingOutput = await startAndRun({
      label: 'Starting local Worker with Cloudflare send_email binding enabled',
      persistTo: stateEmailBinding,
      envFile: varsEmailBinding,
      extraWranglerArgs: ['--config', emailBindingConfig],
      childEnv: {
        VWCF_LOCAL_E2E: '1',
        VWCF_EMAIL_BINDING_CHECK: '1',
      },
    });
    assert.ok(
      emailBindingOutput.includes('send_email binding called with MessageBuilder:'),
      `expected local send_email binding simulation output, got:\n${emailBindingOutput}`,
    );
    assert.ok(
      emailBindingOutput.includes(`From: "Vaultwarden" <${SMTP_FROM}>`),
      `expected formatted From address in send_email output, got:\n${emailBindingOutput}`,
    );
    assert.ok(
      emailBindingOutput.includes('Attachment (inline): logo-gray.png'),
      `expected inline logo attachment in send_email output, got:\n${emailBindingOutput}`,
    );
    assert.ok(
      emailBindingOutput.includes('Attachment (inline): mail-github.png'),
      `expected inline github icon attachment in send_email output, got:\n${emailBindingOutput}`,
    );

    // 5. Test the /admin panel (login, invitations with SIGNUPS_ALLOWED=false, user management,
    //    diagnostics, 404 HTML, diagnostics WebSocket, and logout).
    await startAndRun({
      label: 'Starting local Worker with admin panel enabled (SIGNUPS_ALLOWED=false)',
      persistTo: stateAdmin,
      envFile: varsAdmin,
      extraWranglerArgs: ['--config', r2Config],
      childEnv: {
        VWCF_LOCAL_E2E: '1',
        VWCF_ADMIN_CHECK: '1',
        VWCF_ADMIN_TOKEN: ADMIN_TOKEN,
      },
    });
  } finally {
    stopWorker(worker);
    await pushMock.close();
    await yubicoMock.close();
    await smtpMock.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
  }
}

async function verifyWithoutR2() {
  // Admin panel is disabled by default when ADMIN_TOKEN is unset
  const disabledAdmin = await fetch(`${BASE_URL}/admin`, { headers: { connection: 'close' } });
  assert.equal(disabledAdmin.status, 200);
  assert.ok((await disabledAdmin.text()).includes('admin panel is disabled'));
  const disabledAdminUsers = await fetch(`${BASE_URL}/admin/users`, { headers: { connection: 'close' } });
  assert.equal(disabledAdminUsers.status, 404);

  const { masterPasswordHash } = await register();
  step('without R2 binding: Text Send works, attachments and File Sends fail cleanly without DB orphans');
  const login = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'e2e-no-r2',
    },
  });
  const token = login.access_token;
  const profile = await api('/api/accounts/profile', { token });
  const cipher = await api('/api/ciphers', {
    token,
    json: { type: 2, name: '2.no-r2-cipher', encryptedFor: profile.id, secureNote: { type: 0 } },
  });

  // Text Send works purely on D1
  const textSend = await api('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.no-r2-text-send',
      key: '2.key',
      deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      disabled: false,
      text: { text: '2.hello', hidden: false },
    },
  });
  const sendTok = await api('/identity/connect/token', {
    form: { grant_type: 'send_access', client_id: 'web', send_id: textSend.accessId },
  });
  const access = await api('/api/sends/access', { method: 'POST', token: sendTok.access_token });
  assert.equal(access.text.text, '2.hello');

  // Attachment & File Send return 400 with a clear error and leave zero orphan rows
  const attRes = await apiRaw(`/api/ciphers/${cipher.id}/attachment/v2`, {
    token,
    json: { key: '2.k', fileName: '2.f', fileSize: 12 },
  });
  assert.equal(attRes.status, 400);
  assert.match(attRes.text, /R2/i);

  const fileSendRes = await apiRaw('/api/sends/file/v2', {
    token,
    json: {
      type: 1,
      name: '2.no-r2-file',
      key: '2.k',
      deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      disabled: false,
      file: { fileName: '2.f' },
      fileLength: 12,
    },
  });
  assert.equal(fileSendRes.status, 400);
  assert.match(fileSendRes.text, /R2/i);

  const sync = await api('/api/sync', { token });
  assert.equal(sync.sends.length, 1);
  assert.equal(sync.ciphers[0].attachments, null);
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

  step('API key login (grant_type=client_credentials)');
  const apiKeyDeviceId = randomUUID();
  const apiKeyLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey2.apiKey,
      scope: 'api',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.ok(apiKeyLogin.access_token);
  assert.equal(apiKeyLogin.token_type, 'Bearer');
  assert.equal(apiKeyLogin.scope, 'api');
  assert.equal(apiKeyLogin.refresh_token, undefined);
  assert.ok(apiKeyLogin.Key);
  assert.ok(apiKeyLogin.PrivateKey);
  assert.equal(apiKeyLogin.Kdf, 0);
  assert.equal(apiKeyLogin.UserDecryptionOptions?.Object, 'userDecryptionOptions');

  const apiKeyProfile = await api('/api/accounts/profile', { token: apiKeyLogin.access_token });
  assert.equal(apiKeyProfile.id, profile.id);
  const apiKeySync = await api('/api/sync', { token: apiKeyLogin.access_token });
  assert.equal(apiKeySync.profile.id, profile.id);

  // Verify the first API-key login persisted the device so the repeat login below exercises the existing-device branch
  const persistedApiKeyDevices = await api('/api/devices', { token });
  assert.ok(persistedApiKeyDevices.data.some((d) => d.identifier === apiKeyDeviceId));
  const persistedApiKeyDevice = await api(`/api/devices/identifier/${apiKeyDeviceId}`, { token });
  assert.equal(persistedApiKeyDevice.identifier, apiKeyDeviceId);

  // Repeat login reusing the existing deviceIdentifier exercises the persisted-device branch
  const apiKeyRepeat = await api('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey2.apiKey,
      scope: 'api',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.ok(apiKeyRepeat.access_token);
  assert.equal((await api('/api/accounts/profile', { token: apiKeyRepeat.access_token })).id, profile.id);

  // Old rotated API key must fail
  const oldApiKeyRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey1.apiKey,
      scope: 'api',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(oldApiKeyRes.status, 400);
  assert.ok(oldApiKeyRes.text.includes('Incorrect client_secret'));

  // Wrong secret, malformed client_id, unsupported scope, and missing/blank deviceIdentifier are rejected
  const badSecretRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: 'wrong-secret',
      scope: 'api',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(badSecretRes.status, 400);
  const badClientIdRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: profile.id,
      client_secret: apiKey2.apiKey,
      scope: 'api',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(badClientIdRes.status, 400);
  const badScopeRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey2.apiKey,
      scope: 'api.organization',
      deviceIdentifier: apiKeyDeviceId,
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(badScopeRes.status, 400);
  const missingDevRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey2.apiKey,
      scope: 'api',
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(missingDevRes.status, 400);
  const blankDevRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${profile.id}`,
      client_secret: apiKey2.apiKey,
      scope: 'api',
      deviceIdentifier: '',
      deviceName: 'e2e-apikey',
      deviceType: '10',
    },
  });
  assert.equal(blankDevRes.status, 400);

  step('HIBP breach check (/api/hibp/breach)');
  assert.equal((await apiRaw('/api/hibp/breach?username=test@example.com')).status, 401);
  for (const bad of ['', 'username=', 'username=.', 'username=..']) {
    const q = bad ? `?${bad}` : '';
    assert.equal((await apiRaw(`/api/hibp/breach${q}`, { token })).status, 400);
  }
  if (LOCAL_E2E) {
    const hibpManual = await api('/api/hibp/breach?username=alice%2Btag%40example.com', { token });
    assert.ok(Array.isArray(hibpManual) && hibpManual.length === 1);
    assert.equal(hibpManual[0].title, 'Manual HIBP Check');
    assert.equal(hibpManual[0].logoPath, 'vw_static/hibp.png');
    assert.ok(hibpManual[0].description.includes('alice%2Btag%40example.com'));

    const hibpXss = await api('/api/hibp/breach?username=%22%3E%3Cscript%3Ealert(1)%3C/script%3E', { token });
    assert.ok(!hibpXss[0].description.includes('<script>'));
    assert.ok(!hibpXss[0].description.includes('"><script>'));
    assert.ok(hibpXss[0].description.includes('%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E'));
  }

  assert.equal((await fetchBytes(`${BASE_URL}/vw_static/hibp.png`)).status, 200);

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
  const oversizedImport = await apiRaw('/api/ciphers/import', {
    token,
    json: {
      folders: Array.from({ length: 1001 }, (_, i) => ({ name: `2.f-${i}` })),
      ciphers: [],
      folderRelationships: [],
    },
  });
  assert.equal(oversizedImport.status, 400);
  assert.match(oversizedImport.text, /Import exceeds maximum allowed size/i);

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
  const impCipher0 = afterImport.ciphers.find((c) => c.name === '2.imp-note-0');
  assert.ok(impCipher0 && impCipher0.favorite && impCipher0.folderId === impFolder0.id);
  assert.ok(afterImport.ciphers.some((c) => c.name === '2.imp-login-1' && c.folderId === impFolder1.id));

  let purgeAttUrl = null;
  if (HAS_R2) {
    const pData = randomBytes(256);
    const pInit = await api(`/api/ciphers/${impCipher0.id}/attachment/v2`, {
      token,
      json: { key: '2.purge-att-key', fileName: '2.purge-att', fileSize: pData.length },
    });
    await apiMultipart(`/api${pInit.url}`, {
      token,
      parts: [{ name: 'data', filename: '2.purge-att', value: pData }],
    });
    purgeAttUrl = (await api(`/api/ciphers/${impCipher0.id}/attachment/${pInit.attachmentId}`, { token })).url;
    assert.equal((await fetchBytes(purgeAttUrl)).status, 200);
  }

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
  if (purgeAttUrl) {
    assert.equal((await fetchBytes(purgeAttUrl)).status, 404, 'vault purge must delete R2 attachments');
  }

  step('KDF change, password change, key rotation (stamp exception), security stamp and account deletion');
  const createPendingAuthReq = async (devId, devType = '10') => {
    const code = randomBytes(16).toString('base64');
    const req = await api('/api/auth-requests/', {
      headers: { 'device-type': devType },
      json: { email, deviceIdentifier: devId, accessCode: code, publicKey: 'cHVi' },
    });
    assert.equal(
      (await apiRaw(`/api/auth-requests/${req.id}/response?code=${encodeURIComponent(code)}`, { headers: { 'device-type': devType } })).status,
      200,
    );
    return { id: req.id, code, devType };
  };
  const assertAuthReqDeleted = async ({ id, code, devType }, label) => {
    assert.equal(
      (await apiRaw(`/api/auth-requests/${id}/response?code=${encodeURIComponent(code)}`, { headers: { 'device-type': devType } })).status,
      400,
      `${label} must invalidate existing auth requests`,
    );
  };

  const authReqBeforeKdf = await createPendingAuthReq(deviceIdentifier, '10');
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
  await assertAuthReqDeleted(authReqBeforeKdf, 'KDF change');
  const preloginAfterKdf = await api('/identity/accounts/prelogin', { json: { email } });
  assert.equal(preloginAfterKdf.kdfIterations, newKdfIter);

  const iosOpts = PUSH_MOCK_URL ? { deviceType: '1', clientId: 'mobile' } : {};
  const activeDevType = iosOpts.deviceType ?? '10';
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
  // Second cipher used to verify stale cross-cipher attachments2 before rotCipher cannot drop rotCipher's attachment
  const rotStaleCipher = await api('/api/ciphers', {
    token,
    json: {
      type: 2,
      name: '2.rot-stale-old',
      encryptedFor: profile.id,
      secureNote: { type: 0 },
    },
  });
  const rotSend = await api('/api/sends', {
    token,
    json: {
      type: 0,
      name: '2.rot-send',
      key: '2.rot-send-key-old',
      deletionDate: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      disabled: false,
      text: { text: '2.rot-send-body', hidden: false },
    },
  });
  let rotAttId = null;
  let rotAttPayload = null;
  if (HAS_R2) {
    rotAttPayload = randomBytes(512);
    const rInit = await api(`/api/ciphers/${rotCipher.id}/attachment/v2`, {
      token,
      json: { key: '2.rot-att-key-old', fileName: '2.rot-att-name-old', fileSize: rotAttPayload.length },
    });
    await apiMultipart(`/api${rInit.url}`, {
      token,
      parts: [{ name: 'data', filename: '2.rot-att-name-old', value: rotAttPayload }],
    });
    rotAttId = rInit.attachmentId;
  }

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

  const authReqBeforePw = await createPendingAuthReq(deviceIdentifier, activeDevType);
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
  await assertAuthReqDeleted(authReqBeforePw, 'password change');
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
  const rotPayload = {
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
          id: rotStaleCipher.id,
          type: 2,
          name: '2.rot-stale-new',
          encryptedFor: profile.id,
          secureNote: { type: 0 },
          ...(rotAttId
            ? { attachments2: { [rotAttId.toUpperCase()]: { fileName: '2.wrong-name', key: '2.wrong-key' } } }
            : {}),
        },
        {
          id: rotCipher.id,
          type: 2,
          name: '2.rot-cipher-new',
          notes: '2.new-notes',
          folderId: rotFolder.id,
          encryptedFor: profile.id,
          secureNote: { type: 0 },
          ...(rotAttId
            ? { attachments2: { [rotAttId.toUpperCase()]: { fileName: '2.rot-att-name-new', key: '2.rot-att-key-new' } } }
            : {}),
        },
      ],
      sends: [],
    },
  };
  // Omitting existing sends must be rejected
  const missingSendRot = await apiRaw('/api/accounts/key-management/rotate-user-account-keys', {
    token,
    json: rotPayload,
  });
  assert.equal(missingSendRot.status, 400);

  rotPayload.accountData.sends = [
    {
      id: rotSend.id,
      type: 0,
      name: '2.rot-send',
      key: '2.rot-send-key-new',
      deletionDate: rotSend.deletionDate,
      disabled: false,
      text: { text: '2.rot-send-body', hidden: false },
    },
  ];
  if (rotAttId) {
    // Omitting an existing attachment from attachments2 must be rejected
    const savedAtt2 = rotPayload.accountData.ciphers[1].attachments2;
    delete rotPayload.accountData.ciphers[1].attachments2;
    const missingAttRot = await apiRaw('/api/accounts/key-management/rotate-user-account-keys', {
      token,
      json: rotPayload,
    });
    assert.equal(missingAttRot.status, 400);
    rotPayload.accountData.ciphers[1].attachments2 = savedAtt2;
  }
  const authReqBeforeRot = await createPendingAuthReq(deviceIdentifier, activeDevType);
  await api('/api/accounts/key-management/rotate-user-account-keys', { token, json: rotPayload });
  await assertAuthReqDeleted(authReqBeforeRot, 'key rotation');

  // Old JWT is now rejected after key rotation cleared stamp_exception
  const staleProfile = await apiRaw('/api/accounts/profile', { token });
  assert.equal(staleProfile.status, 401);

  ({ token, deviceIdentifier } = await loginWith(rotKeyHash, iosOpts));
  const afterRotate = await api('/api/sync', { token });
  assert.equal(afterRotate.profile.key, '2.rotated-user-key');
  assert.equal(afterRotate.userDecryption.userKeyId, null);
  assert.equal(afterRotate.folders[0].name, '2.rot-folder-new');
  const rotatedCipher = afterRotate.ciphers.find((c) => c.id === rotCipher.id);
  assert.ok(rotatedCipher);
  assert.equal(rotatedCipher.name, '2.rot-cipher-new');
  assert.equal(afterRotate.sends.length, 1);
  assert.equal(afterRotate.sends[0].key, '2.rot-send-key-new');
  if (rotAttId) {
    const rotAtt = rotatedCipher.attachments.find((a) => a.id === rotAttId);
    assert.ok(rotAtt);
    assert.equal(rotAtt.fileName, '2.rot-att-name-new');
    assert.equal(rotAtt.key, '2.rot-att-key-new');
    const rotDl = await fetchBytes(rotAtt.url);
    assert.equal(rotDl.status, 200);
    assert.deepEqual(rotDl.buf, rotAttPayload);
  }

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
  const authReqBeforeStamp = await createPendingAuthReq(deviceIdentifier, activeDevType);
  await api('/api/accounts/security-stamp', { token, json: { masterPasswordHash: rotKeyHash } });
  await assertAuthReqDeleted(authReqBeforeStamp, 'security-stamp reset');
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

  // Re-login and delete account (sends LogOut push then unregisters push devices, and cleans R2)
  ({ token, deviceIdentifier } = await loginWith(rotKeyHash, iosOpts));
  const devicesAfterStamp = await api('/api/devices', { token });
  assert.equal(devicesAfterStamp.data.length, 1);

  let deleteAttUrl = null;
  let deleteSendUrl = null;
  if (HAS_R2) {
    if (rotAttId) {
      deleteAttUrl = (await api(`/api/ciphers/${rotCipher.id}/attachment/${rotAttId}`, { token })).url;
      assert.equal((await fetchBytes(deleteAttUrl)).status, 200);
    }
    const delSendBytes = randomBytes(128);
    const delSendInit = await api('/api/sends/file/v2', {
      token,
      json: {
        type: 1,
        name: '2.del-acct-file-send',
        key: '2.del-acct-key',
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        disabled: false,
        file: { fileName: '2.del-acct-file' },
        fileLength: delSendBytes.length,
      },
    });
    await apiMultipart(`/api${delSendInit.url}`, {
      token,
      parts: [{ name: 'data', filename: '2.del-acct-file', value: delSendBytes }],
    });
    const delSendTok = await api('/identity/connect/token', {
      form: { grant_type: 'send_access', client_id: 'web', send_id: delSendInit.sendResponse.accessId },
    });
    deleteSendUrl = (
      await api(`/api/sends/access/file/${delSendInit.sendResponse.file.id}`, {
        method: 'POST',
        token: delSendTok.access_token,
      })
    ).url;
    assert.equal((await fetchBytes(deleteSendUrl)).status, 200);
  }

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
  const authReqBeforeDelete = await createPendingAuthReq(deviceIdentifier, activeDevType);
  await api('/api/accounts/delete', { token, json: { masterPasswordHash: rotKeyHash } });
  await assertAuthReqDeleted(authReqBeforeDelete, 'account deletion');
  if (deleteAttUrl) {
    assert.equal((await fetchBytes(deleteAttUrl)).status, 404, 'account delete must remove R2 attachments');
  }
  if (deleteSendUrl) {
    assert.equal((await fetchBytes(deleteSendUrl)).status, 404, 'account delete must remove R2 file Sends');
  }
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

async function smtpMockApi(path, method = 'GET') {
  const res = await fetch(`${SMTP_MOCK_URL}${path}`, { method, headers: { connection: 'close' } });
  assert.equal(res.status, 200, `SMTP mock ${method} ${path} failed with ${res.status}`);
  return res.json();
}

async function waitForSmtpMessages(minCount, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const { messages } = await smtpMockApi('/__mock/messages');
    if (messages.length >= minCount) return messages;
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for ${minCount} SMTP message(s), got ${messages.length}`);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

async function verifyEmailSmtp() {
  step('SMTP email sending: signup verification, welcome, new-device login, hint, Email 2FA, OTP, email change, delete recovery');
  await smtpMockApi('/__mock/reset', 'POST');

  const mailEmail = `smtp-${randomUUID()}@example.com`;
  const mailPassword = `Password-${randomUUID()}`;
  const hint = 'my secret e2e hint';

  // 1. Signup verification (SIGNUPS_VERIFY=true) sends email and returns 204
  const verifyReq = await apiRaw('/identity/accounts/register/send-verification-email', {
    json: { email: mailEmail, name: 'SMTP User' },
  });
  assert.equal(verifyReq.status, 204, `expected 204 when SIGNUPS_VERIFY=true, got ${verifyReq.status} ${verifyReq.text}`);

  let messages = await waitForSmtpMessages(1);
  assert.equal(messages.length, 1);
  const regMail = messages[0];
  assert.equal(regMail.authenticated, true);
  assert.equal(regMail.envelopeFrom, SMTP_FROM);
  assert.equal(regMail.envelopeTo, mailEmail);
  assert.equal(regMail.subject, 'Verify Your Email');
  assert.equal(regMail.hasLogoCid, true);
  assert.equal(regMail.hasGithubCid, true);

  const regLinkMatch = regMail.text.match(/#\/finish-signup\/\?([^\s]+)/);
  assert.ok(regLinkMatch, `missing finish-signup link in verification email:\n${regMail.text}`);
  const regToken = new URLSearchParams(regLinkMatch[1]).get('token');
  assert.ok(regToken, 'missing token query param in verification email');

  // Verification link click check: bad token fails, valid token succeeds
  const badClicked = await apiRaw('/identity/accounts/register/verification-email-clicked', {
    json: { email: mailEmail, emailVerificationToken: 'invalid-token' },
  });
  assert.equal(badClicked.status, 400);
  await api('/identity/accounts/register/verification-email-clicked', {
    json: { email: mailEmail, emailVerificationToken: regToken },
  });

  // Finish registration with the verified token -> sends Welcome email
  const masterKey = pbkdf2Sync(mailPassword, mailEmail, KDF_ITERATIONS, 32, 'sha256');
  const masterPasswordHash = pbkdf2Sync(masterKey, mailPassword, 1, 32, 'sha256').toString('base64');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const expandKey = (mk, info) => createHmac('sha256', mk).update(`${info}\x01`).digest();
  const encKey = expandKey(masterKey, 'enc');
  const macKey = expandKey(masterKey, 'mac');
  const userKey = randomBytes(64);
  const protectedUserKey = encString(userKey, encKey, macKey);
  const protectedPrivateKey = encString(privateKey, userKey.subarray(0, 32), userKey.subarray(32, 64));

  await smtpMockApi('/__mock/reset', 'POST');
  await api('/identity/accounts/register/finish', {
    json: {
      email: mailEmail,
      masterPasswordHash,
      masterPasswordHint: hint,
      userSymmetricKey: protectedUserKey,
      userAsymmetricKeys: {
        publicKey: publicKey.toString('base64'),
        encryptedPrivateKey: protectedPrivateKey,
      },
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
      emailVerificationToken: regToken,
    },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].subject, 'Welcome');

  // Re-requesting verification email for existing user returns 204 without sending email (anti-enumeration)
  await smtpMockApi('/__mock/reset', 'POST');
  const dupReg = await apiRaw('/identity/accounts/register/send-verification-email', {
    json: { email: mailEmail, name: 'Dup' },
  });
  assert.equal(dupReg.status, 204);
  await new Promise((r) => setTimeout(r, 150));
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 0);

  // 2. New device login notification (only on first login for a device)
  const devId = randomUUID();
  const loginRes = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: devId,
      deviceName: 'smtp-test-browser',
    },
  });
  let token = loginRes.access_token;
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.ok(messages[0].subject.includes('New Device Logged In'), `unexpected subject: ${messages[0].subject}`);
  assert.ok(messages[0].text.includes('Smtp-test-browser'));

  // Re-login with same device does NOT send another new-device email
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: devId,
      deviceName: 'smtp-test-browser',
    },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 0);

  // 3. Password hint email + anti-enumeration for unknown user
  await api('/api/accounts/password-hint', { json: { email: mailEmail } });
  messages = await waitForSmtpMessages(1);
  assert.equal(messages.length, 1);
  assert.ok(messages[0].text.includes(hint), `expected hint in email body:\n${messages[0].text}`);

  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/accounts/password-hint', { json: { email: `nobody-${randomUUID()}@example.com` } });
  await new Promise((r) => setTimeout(r, 150));
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 0);

  // 4. Email 2FA setup (including attempt limit), login, remember device, and recovery code email
  const email2faTarget = `mfa-${randomUUID()}@example.com`;
  const getEmail2fa = await api('/api/two-factor/get-email', { token, json: { masterPasswordHash } });
  assert.equal(getEmail2fa.email.enabled, false);
  assert.ok(getEmail2fa.userVerificationToken);

  await api('/api/two-factor/send-email', {
    token,
    json: { email: email2faTarget, userVerificationToken: getEmail2fa.userVerificationToken },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, email2faTarget);
  const setupCodeMatch = messages[0].text.match(/\b(\d{6})\b/);
  assert.ok(setupCodeMatch, `missing 6-digit setup code in:\n${messages[0].text}`);
  const setupCode = setupCodeMatch[1];
  const wrongSetupCode = setupCode === '000000' ? '111111' : '000000';

  // Exhausting EMAIL_ATTEMPTS_LIMIT (3) wrong setup codes invalidates the challenge
  for (let i = 0; i < 3; i++) {
    const badSetup = await apiRaw('/api/two-factor/email', {
      method: 'PUT',
      token,
      json: { email: email2faTarget, token: wrongSetupCode, userVerificationToken: getEmail2fa.userVerificationToken },
    });
    assert.equal(badSetup.status, 400);
  }
  const exhaustedSetup = await apiRaw('/api/two-factor/email', {
    method: 'PUT',
    token,
    json: { email: email2faTarget, token: setupCode, userVerificationToken: getEmail2fa.userVerificationToken },
  });
  assert.equal(exhaustedSetup.status, 400, 'setup challenge must be invalidated after attempt limit');

  // Re-send setup code and complete with the valid code
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/two-factor/send-email', {
    token,
    json: { email: email2faTarget, userVerificationToken: getEmail2fa.userVerificationToken },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  const setupCode2 = messages[0].text.match(/\b(\d{6})\b/)?.[1];
  assert.ok(setupCode2, 'missing second 6-digit setup code');
  await api('/api/two-factor/email', {
    method: 'PUT',
    token,
    json: { email: email2faTarget, token: setupCode2, userVerificationToken: getEmail2fa.userVerificationToken },
  });

  // Login without 2FA returns provider 1 with obscured email
  const mfaDevId = randomUUID();
  const promptRes = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
    },
  });
  assert.equal(promptRes.status, 400);
  const promptJson = JSON.parse(promptRes.text);
  assert.deepEqual(promptJson.TwoFactorProviders, ['1']);
  assert.ok(promptJson.TwoFactorProviders2['1'].Email.startsWith('mf'));
  assert.ok(promptJson.TwoFactorProviders2['1'].Email.endsWith('@example.com'));

  // Request login 2FA email code
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/two-factor/send-email-login', {
    json: { email: mailEmail, masterPasswordHash, deviceIdentifier: mfaDevId },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, email2faTarget);
  const loginCode = messages[0].text.match(/\b(\d{6})\b/)?.[1];
  assert.ok(loginCode, 'missing 6-digit login 2FA code');

  // Wrong code rejected; valid code + remember=1 succeeds
  const wrong2fa = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
      twoFactorProvider: '1',
      twoFactorToken: loginCode === '000000' ? '111111' : '000000',
    },
  });
  assert.equal(wrong2fa.status, 400);

  const ok2fa = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
      twoFactorProvider: '1',
      twoFactorToken: loginCode,
      twoFactorRemember: '1',
    },
  });
  assert.ok(ok2fa.access_token);
  assert.ok(ok2fa.TwoFactorToken, 'expected TwoFactorToken when remember=1 with Email 2FA');

  // Replaying the consumed email 2FA code fails
  const replay2fa = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
      twoFactorProvider: '1',
      twoFactorToken: loginCode,
    },
  });
  assert.equal(replay2fa.status, 400);

  // Remember token works on subsequent login
  const rememberedLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
      twoFactorProvider: '5',
      twoFactorToken: ok2fa.TwoFactorToken,
    },
  });
  assert.ok(rememberedLogin.access_token);

  // Recovery code login disables Email 2FA and sends recover_twofactor email
  const recoverResp = await api('/api/two-factor/get-recover', { token, json: { masterPasswordHash } });
  assert.ok(recoverResp.code);
  await smtpMockApi('/__mock/reset', 'POST');
  const recoveredLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: mailEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: mfaDevId,
      deviceName: 'mfa-browser',
      twoFactorProvider: '8',
      twoFactorToken: recoverResp.code,
    },
  });
  assert.ok(recoveredLogin.access_token);
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.ok(messages[0].subject.toLowerCase().includes('two-step'), `unexpected recovery subject: ${messages[0].subject}`);

  // 5. Protected Actions OTP: request-otp, 30s cooldown, non-destructive use, verify-otp, replay rejected
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/accounts/request-otp', { method: 'POST', token });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  const otpCode = messages[0].text.match(/\b(\d{6})\b/)?.[1];
  assert.ok(otpCode, 'missing 6-digit protected action OTP');

  const cooldownHit = await apiRaw('/api/accounts/request-otp', { method: 'POST', token });
  assert.equal(cooldownHit.status, 400);

  // Use OTP for get-email (non-destructive)
  const getEmailWithOtp = await api('/api/two-factor/get-email', { token, json: { otp: otpCode } });
  assert.equal(getEmailWithOtp.email.enabled, false);

  // Verify OTP (destructive) then replay fails
  await api('/api/accounts/verify-otp', { token, json: { otp: otpCode } });
  const replayOtp = await apiRaw('/api/accounts/verify-otp', { token, json: { otp: otpCode } });
  assert.equal(replayOtp.status, 400);

  // 6. Verify-email & verify-email-token
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/accounts/verify-email', { method: 'POST', token });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  const verifyLink = messages[0].text.match(/#\/verify-email\/?\?([^\s]+)/);
  assert.ok(verifyLink, `missing verify-email link:\n${messages[0].text}`);
  const verifyParams = new URLSearchParams(verifyLink[1]);
  await api('/api/accounts/verify-email-token', {
    json: { userId: verifyParams.get('userId'), token: verifyParams.get('token') },
  });

  // 7. Email change (email-token -> email)
  const newEmail = `smtp-changed-${randomUUID()}@example.com`;
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/accounts/email-token', {
    token,
    json: { masterPasswordHash, newEmail },
  });
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, newEmail);
  const emailChangeToken = messages[0].text.match(/\b(\d{6})\b/)?.[1];
  assert.ok(emailChangeToken, 'missing 6-digit email change token');

  const newMasterKey = pbkdf2Sync(mailPassword, newEmail, KDF_ITERATIONS, 32, 'sha256');
  const newMasterPasswordHash = pbkdf2Sync(newMasterKey, mailPassword, 1, 32, 'sha256').toString('base64');
  const newProtectedUserKey = encString(userKey, expandKey(newMasterKey, 'enc'), expandKey(newMasterKey, 'mac'));

  const badEmailChange = await apiRaw('/api/accounts/email', {
    token,
    json: {
      masterPasswordHash,
      newEmail,
      key: newProtectedUserKey,
      newMasterPasswordHash,
      token: emailChangeToken === '000000' ? '111111' : '000000',
    },
  });
  assert.equal(badEmailChange.status, 400);

  await api('/api/accounts/email', {
    token,
    json: {
      masterPasswordHash,
      newEmail,
      key: newProtectedUserKey,
      newMasterPasswordHash,
      token: emailChangeToken,
    },
  });

  // Old session is revoked; login with new email succeeds
  assert.equal((await apiRaw('/api/accounts/profile', { token })).status, 401);
  const newEmailLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: newEmail,
      password: newMasterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: devId,
      deviceName: 'smtp-test-browser',
    },
  });
  assert.ok(newEmailLogin.access_token);

  // 8. Delete account recovery via email
  await smtpMockApi('/__mock/reset', 'POST');
  await api('/api/accounts/delete-recover', { json: { email: newEmail } });
  messages = await waitForSmtpMessages(1);
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, newEmail);
  const delLink = messages[0].text.match(/#\/verify-recover-delete\/?\?([^\s]+)/);
  assert.ok(delLink, `missing recover-delete link:\n${messages[0].text}`);
  const delParams = new URLSearchParams(delLink[1]);
  await api('/api/accounts/delete-recover-token', {
    json: { userId: delParams.get('userId'), token: delParams.get('token') },
  });

  const loginAfterDel = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: newEmail,
      password: newMasterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'after-delete',
    },
  });
  assert.equal(loginAfterDel.status, 400);

  // 9. Admin panel SMTP test & email invitation flow (invite -> resend -> register via invite token)
  const adminLoginRes = await fetch(`${BASE_URL}/admin`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', connection: 'close' },
    body: new URLSearchParams({ token: ADMIN_TOKEN }),
  });
  assert.equal(adminLoginRes.status, 303);
  assert.equal(adminLoginRes.headers.get('location'), '/admin');
  const adminCookie = adminLoginRes.headers.get('set-cookie')?.split(';')[0];
  assert.ok(adminCookie?.startsWith('VW_ADMIN='), `missing VW_ADMIN cookie: ${adminCookie}`);

  await smtpMockApi('/__mock/reset', 'POST');
  const testSmtpEmail = `smtp-admin-test-${randomUUID()}@example.com`;
  const testSmtpRes = await fetch(`${BASE_URL}/admin/test/smtp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
    body: JSON.stringify({ email: testSmtpEmail }),
  });
  assert.equal(testSmtpRes.status, 200, await testSmtpRes.text());
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, testSmtpEmail);
  assert.ok(messages[0].subject.includes('SMTP Test'), `unexpected test subject: ${messages[0].subject}`);

  await smtpMockApi('/__mock/reset', 'POST');
  const invitedMail = `smtp-invited-${randomUUID()}@example.com`;
  const inviteRes = await fetch(`${BASE_URL}/admin/invite`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
    body: JSON.stringify({ email: invitedMail }),
  });
  assert.equal(inviteRes.status, 200);
  const invitedUser = await inviteRes.json();
  assert.equal(invitedUser.email, invitedMail);
  assert.equal(invitedUser._status, 1);

  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, invitedMail);
  const inviteLink = messages[0].text.match(/#\/accept-organization\/?\?([^\s]+)/);
  assert.ok(inviteLink, `missing accept-organization invite link:\n${messages[0].text}`);
  const inviteParams = new URLSearchParams(inviteLink[1]);

  // Resend invite before acceptance
  await smtpMockApi('/__mock/reset', 'POST');
  const resendRes = await fetch(`${BASE_URL}/admin/users/${invitedUser.id}/invite/resend`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
  });
  assert.equal(resendRes.status, 200);
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].envelopeTo, invitedMail);

  // Complete registration using the Bitwarden Web Vault accept-organization flow
  const orgId = inviteParams.get('organizationId');
  const orgUserId = inviteParams.get('organizationUserId');
  const invToken = inviteParams.get('token');
  const policiesRes = await api(
    `/api/organizations/${orgId}/policies/token?token=${encodeURIComponent(invToken)}&email=${encodeURIComponent(invitedMail)}&organizationUserId=${encodeURIComponent(orgUserId)}`,
  );
  assert.equal(policiesRes.object, 'list');
  assert.deepEqual(policiesRes.data, []);

  const invPass = `Password-${randomUUID()}`;
  const invMasterKey = pbkdf2Sync(invPass, invitedMail, KDF_ITERATIONS, 32, 'sha256');
  const invHash = pbkdf2Sync(invMasterKey, invPass, 1, 32, 'sha256').toString('base64');
  const invUserKey = randomBytes(64);
  const invProtectedKey = encString(invUserKey, expandKey(invMasterKey, 'enc'), expandKey(invMasterKey, 'mac'));
  await api('/identity/accounts/register/finish', {
    json: {
      email: invitedMail,
      masterPasswordHash: invHash,
      userSymmetricKey: invProtectedKey,
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
      organizationUserId: orgUserId,
      orgInviteToken: invToken,
    },
  });

  // Web Vault logs in and calls POST /api/organizations/{orgId}/users/{orgUserId}/accept
  const invLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: invitedMail,
      password: invHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'smtp-invite-e2e',
    },
  });
  await api(`/api/organizations/${orgId}/users/${orgUserId}/accept`, {
    method: 'POST',
    token: invLogin.access_token,
    json: { token: invToken },
  });

  // Resending after acceptance fails with 400
  const resendAfter = await fetch(`${BASE_URL}/admin/users/${invitedUser.id}/invite/resend`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
  });
  assert.equal(resendAfter.status, 400);

  // Revoking (deleting) a pending email invite invalidates its token even when SIGNUPS_ALLOWED=true
  await smtpMockApi('/__mock/reset', 'POST');
  const revokedMail = `smtp-revoked-${randomUUID()}@example.com`;
  const revokedInviteRes = await fetch(`${BASE_URL}/admin/invite`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
    body: JSON.stringify({ email: revokedMail }),
  });
  assert.equal(revokedInviteRes.status, 200);
  const revokedUser = await revokedInviteRes.json();
  ({ messages } = await smtpMockApi('/__mock/messages'));
  assert.equal(messages.length, 1);
  const revokedLink = messages[0].text.match(/#\/accept-organization\/?\?([^\s]+)/);
  assert.ok(revokedLink);
  const revokedParams = new URLSearchParams(revokedLink[1]);

  const delRevokedRes = await fetch(`${BASE_URL}/admin/users/${revokedUser.id}/delete`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: adminCookie, connection: 'close' },
    body: '{}',
  });
  assert.equal(delRevokedRes.status, 200);

  const revokedPolicies = await apiRaw(
    `/api/organizations/${revokedParams.get('organizationId')}/policies/token?token=${encodeURIComponent(revokedParams.get('token'))}&email=${encodeURIComponent(revokedMail)}&organizationUserId=${encodeURIComponent(revokedParams.get('organizationUserId'))}`,
  );
  assert.equal(revokedPolicies.status, 400);

  const revokedFinish = await apiRaw('/identity/accounts/register/finish', {
    json: {
      email: revokedMail,
      masterPasswordHash: invHash,
      userSymmetricKey: invProtectedKey,
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
      organizationUserId: revokedParams.get('organizationUserId'),
      orgInviteToken: revokedParams.get('token'),
    },
  });
  assert.equal(revokedFinish.status, 400);
}

async function verifyAdminPage() {
  step('Admin panel: login, cookies, static assets, invitations, user management, diagnostics, logout');

  // 1. Unauthenticated access: /admin renders login, /admin/users/overview returns 401 HTML with redirect, /admin/users returns 401 JSON
  const loginPage = await fetch(`${BASE_URL}/admin`, { headers: { connection: 'close' } });
  assert.equal(loginPage.status, 200);
  assert.ok((await loginPage.text()).includes('Authentication key needed to continue'));

  const unauthOverview = await fetch(`${BASE_URL}/admin/users/overview`, { headers: { connection: 'close' } });
  assert.equal(unauthOverview.status, 401);
  const unauthOverviewHtml = await unauthOverview.text();
  assert.ok(unauthOverviewHtml.includes('value="/users/overview"'));

  const unauthUsers = await fetch(`${BASE_URL}/admin/users`, { headers: { connection: 'close' } });
  assert.equal(unauthUsers.status, 401);

  // Wrong token returns 401
  const badLogin = await fetch(`${BASE_URL}/admin`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', connection: 'close' },
    body: new URLSearchParams({ token: 'wrong-admin-token' }),
  });
  assert.equal(badLogin.status, 401);
  assert.equal(badLogin.headers.get('set-cookie'), null);

  // Open-redirect attempt in redirect field is ignored and falls back to PRG redirect to /admin
  const evilRedirect = await fetch(`${BASE_URL}/admin`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', connection: 'close' },
    body: new URLSearchParams({ token: ADMIN_TOKEN, redirect: '//evil.example.com' }),
  });
  assert.equal(evilRedirect.status, 303);
  assert.equal(evilRedirect.headers.get('location'), '/admin');

  // Valid login with safe redirect returns 303 to /admin/users/overview and sets hardened cookie
  const okLogin = await fetch(`${BASE_URL}/admin`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', connection: 'close' },
    body: new URLSearchParams({ token: ADMIN_TOKEN, redirect: '/users/overview' }),
  });
  assert.equal(okLogin.status, 303);
  assert.equal(okLogin.headers.get('location'), '/admin/users/overview');
  const setCookie = okLogin.headers.get('set-cookie') ?? '';
  assert.ok(setCookie.includes('VW_ADMIN='), `missing cookie: ${setCookie}`);
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('SameSite=Strict'));
  assert.ok(setCookie.includes('Secure'));
  assert.ok(setCookie.includes('Path=/admin'));
  const adminCookie = setCookie.split(';')[0];

  const adminFetch = (path, { method = 'GET', json, headers = {} } = {}) => {
    const reqHeaders = { cookie: adminCookie, connection: 'close', ...headers };
    let body;
    if (json !== undefined) {
      reqHeaders['content-type'] = 'application/json';
      body = JSON.stringify(json);
    }
    return fetch(`${BASE_URL}${path}`, { method, redirect: 'manual', headers: reqHeaders, body });
  };

  // 2. Settings page & static assets under /vw_static/
  const settingsRes = await adminFetch('/admin');
  assert.equal(settingsRes.status, 200);
  const settingsHtml = await settingsRes.text();
  assert.ok(settingsHtml.includes('input_admin_token'));
  assert.ok(settingsHtml.includes('input_disable_admin_token'));
  assert.ok(settingsHtml.includes('id="smtpTest"'));
  assert.ok(!settingsHtml.includes(ADMIN_TOKEN), 'raw ADMIN_TOKEN must never be rendered in HTML');
  assert.ok(!settingsHtml.includes('e2e-hibp-secret-key'), 'raw HIBP_API_KEY must never be rendered in HTML');

  for (const asset of ['/vw_static/admin.js', '/vw_static/admin.css', '/vw_static/inter.woff2']) {
    const assetRes = await fetch(`${BASE_URL}${asset}`, { headers: { connection: 'close' } });
    assert.equal(assetRes.status, 200, `expected 200 for ${asset}`);
  }

  // State-changing endpoints enforce application/json Content-Type
  const missingCt = await adminFetch('/admin/users/update_revision', { method: 'POST' });
  assert.equal(missingCt.status, 415);

  // Read-only config endpoints return clear 400 messages explaining Cloudflare management
  for (const path of ['/admin/config', '/admin/config/delete', '/admin/config/backup_db']) {
    const res = await adminFetch(path, { method: 'POST', json: {} });
    assert.equal(res.status, 400);
    assert.ok((await res.text()).includes('Cloudflare'));
  }

  // 3. With SIGNUPS_ALLOWED=false, uninvited signup is blocked, while admin-invited user can register
  const uninvitedEmail = `uninvited-${randomUUID()}@example.com`;
  const blockedSignup = await apiRaw('/identity/accounts/register/send-verification-email', {
    json: { email: uninvitedEmail, name: 'Blocked' },
  });
  assert.equal(blockedSignup.status, 400);

  const invitedEmail = `admin-invited-${randomUUID()}@example.com`;
  const inviteRes = await adminFetch('/admin/invite', { method: 'POST', json: { email: invitedEmail } });
  assert.equal(inviteRes.status, 200);
  const invitedUser = await inviteRes.json();
  assert.equal(invitedUser.email, invitedEmail);
  assert.equal(invitedUser._status, 1);

  // Duplicate invite returns 409 Conflict; resend returns 400 when mail is disabled
  const dupInvite = await adminFetch('/admin/invite', { method: 'POST', json: { email: invitedEmail } });
  assert.equal(dupInvite.status, 409);
  const noMailResend = await adminFetch(`/admin/users/${invitedUser.id}/invite/resend`, { method: 'POST', json: {} });
  assert.equal(noMailResend.status, 400);

  // Invited user finishes signup
  const expandKey = (mk, info) => createHmac('sha256', mk).update(`${info}\x01`).digest();
  const userPass = `Password-${randomUUID()}`;
  const masterKey = pbkdf2Sync(userPass, invitedEmail, KDF_ITERATIONS, 32, 'sha256');
  const masterPasswordHash = pbkdf2Sync(masterKey, userPass, 1, 32, 'sha256').toString('base64');
  const userKey = randomBytes(64);
  const protectedUserKey = encString(userKey, expandKey(masterKey, 'enc'), expandKey(masterKey, 'mac'));
  const regToken = await api('/identity/accounts/register/send-verification-email', {
    json: { email: invitedEmail, name: 'Invited User' },
  });
  await api('/identity/accounts/register/finish', {
    json: {
      email: invitedEmail,
      masterPasswordHash,
      userSymmetricKey: protectedUserKey,
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
      emailVerificationToken: regToken,
    },
  });

  // Login as invited user, create a cipher, and enable Authenticator 2FA
  const devId = randomUUID();
  const userLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: invitedEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: devId,
      deviceName: 'admin-e2e-browser',
    },
  });
  const userToken = userLogin.access_token;
  await api('/api/ciphers', {
    token: userToken,
    json: { type: 2, name: '2.admin-test-cipher', encryptedFor: invitedUser.id, secureNote: { type: 0 } },
  });
  const totpSetup = await api('/api/two-factor/get-authenticator', { token: userToken, json: { masterPasswordHash } });
  const totpKey = totpSetup.authenticator.key;
  const totpToken = generateTotp(totpKey, Math.floor(Date.now() / 1000));
  await api('/api/two-factor/authenticator', {
    token: userToken,
    json: { key: totpKey, token: totpToken, userVerificationToken: totpSetup.userVerificationToken },
  });

  // 4. Users JSON, by-id, by-mail, overview
  const usersListRes = await adminFetch('/admin/users');
  assert.equal(usersListRes.status, 200);
  const usersList = await usersListRes.json();
  const foundUser = usersList.find((u) => u.id === invitedUser.id);
  assert.ok(foundUser);
  assert.equal(foundUser.twoFactorEnabled, true);
  assert.equal(foundUser.userEnabled, true);
  assert.ok(foundUser.lastActive);

  const byIdRes = await adminFetch(`/admin/users/${invitedUser.id}`);
  assert.equal(byIdRes.status, 200);
  assert.equal((await byIdRes.json()).email, invitedEmail);

  const byMailRes = await adminFetch(`/admin/users/by-mail/${encodeURIComponent(invitedEmail)}`);
  assert.equal(byMailRes.status, 200);
  assert.equal((await byMailRes.json()).id, invitedUser.id);

  const overviewRes = await adminFetch('/admin/users/overview');
  assert.equal(overviewRes.status, 200);
  const overviewHtml = await overviewRes.text();
  assert.ok(overviewHtml.includes(invitedEmail));
  assert.ok(overviewHtml.includes('2FA'));

  // 5. Remove 2FA, Deauth, Disable, Enable, Update revisions, Delete
  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}/remove-2fa`, { method: 'POST', json: {} })).status, 200);
  const afterRemove2fa = await (await adminFetch(`/admin/users/${invitedUser.id}`)).json();
  assert.equal(afterRemove2fa.twoFactorEnabled, false);

  const invitedApiKey = await api('/api/accounts/api-key', { token: userToken, json: { masterPasswordHash } });

  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}/deauth`, { method: 'POST', json: {} })).status, 200);
  assert.equal((await apiRaw('/api/accounts/profile', { token: userToken })).status, 401);

  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}/disable`, { method: 'POST', json: {} })).status, 200);
  const disabledWrongSecret = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${invitedUser.id}`,
      client_secret: 'wrong-secret',
      scope: 'api',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'disabled-apikey-wrong-secret',
    },
  });
  assert.equal(disabledWrongSecret.status, 400);
  assert.ok(disabledWrongSecret.text.includes('Incorrect client_secret'));
  const disabledApiKeyLogin = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: `user.${invitedUser.id}`,
      client_secret: invitedApiKey.apiKey,
      scope: 'api',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'disabled-apikey-test',
    },
  });
  assert.equal(disabledApiKeyLogin.status, 400);
  assert.ok(disabledApiKeyLogin.text.includes('disabled'));
  const disabledLogin = await apiRaw('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: invitedEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'disabled-test',
    },
  });
  assert.equal(disabledLogin.status, 400);
  assert.ok(disabledLogin.text.includes('disabled'));

  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}/enable`, { method: 'POST', json: {} })).status, 200);
  const reEnabledLogin = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: invitedEmail,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'reenabled-test',
    },
  });
  assert.ok(reEnabledLogin.access_token);

  const revBefore = await api('/api/accounts/revision-date', { token: reEnabledLogin.access_token });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await adminFetch('/admin/users/update_revision', { method: 'POST', json: {} })).status, 200);
  const revAfter = await api('/api/accounts/revision-date', { token: reEnabledLogin.access_token });
  assert.ok(revAfter > revBefore, `expected revision date to advance (${revBefore} -> ${revAfter})`);

  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}/delete`, { method: 'POST', json: {} })).status, 200);
  assert.equal((await adminFetch(`/admin/users/${invitedUser.id}`)).status, 404);

  // 6. Organizations overview & Diagnostics
  const orgsRes = await adminFetch('/admin/organizations/overview');
  assert.equal(orgsRes.status, 200);
  assert.ok((await orgsRes.text()).includes('Organizations'));

  const diagRes = await adminFetch('/admin/diagnostics');
  assert.equal(diagRes.status, 200);
  const diagHtml = await diagRes.text();
  assert.ok(diagHtml.includes('SQLite (Cloudflare D1)'));
  assert.ok(diagHtml.includes('id="diagnostics_json"'));

  const diagConfigRes = await adminFetch('/admin/diagnostics/config', { headers: { accept: 'application/json' } });
  assert.equal(diagConfigRes.status, 200);
  const diagConfig = await diagConfigRes.json();
  assert.equal(diagConfig.admin_token, '***');
  assert.ok(!JSON.stringify(diagConfig).includes(ADMIN_TOKEN));
  assert.equal(diagConfig.hibp_api_key, '***');
  assert.equal(diagConfig.trash_auto_delete_days, 30);
  assert.ok(!JSON.stringify(diagConfig).includes('e2e-hibp-secret-key'));

  for (const code of [400, 401, 403, 404]) {
    const httpErrRes = await adminFetch(`/admin/diagnostics/http?code=${code}`);
    assert.equal(httpErrRes.status, code);
    assert.ok((await httpErrRes.text()).includes(`"message":"Testing error ${code} response",`));
  }

  // 404 HTML page and connector headers checked by admin diagnostics JS
  const notFoundRes = await adminFetch('/admin/does-not-exist');
  assert.equal(notFoundRes.status, 404);
  assert.ok((await notFoundRes.text()).includes('return to the web-vault'));

  const connectorRes = await fetch(`${BASE_URL}/webauthn-connector.html`, { redirect: 'follow' });
  assert.equal(connectorRes.status, 200);
  assert.equal(connectorRes.headers.get('x-frame-options'), null);
  assert.equal(connectorRes.headers.get('content-security-policy'), null);

  // Diagnostics WebSocket check (`anonymous-hub?token=admin-diagnostics`)
  const wsUrl = `${BASE_URL.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:')}/notifications/anonymous-hub?token=admin-diagnostics`;
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    const timer = setTimeout(() => reject(new Error('admin-diagnostics WebSocket timed out')), 5_000);
    ws.onopen = () => {
      clearTimeout(timer);
      ws.close();
      resolve();
    };
    ws.onerror = (err) => {
      clearTimeout(timer);
      reject(new Error(`admin-diagnostics WebSocket failed: ${err?.message ?? err}`));
    };
  });

  // 7. Logout requires POST (GET rejected) and clears cookie
  const getLogoutRes = await adminFetch('/admin/logout');
  assert.equal(getLogoutRes.status, 405);
  const logoutRes = await adminFetch('/admin/logout', { method: 'POST' });
  assert.equal(logoutRes.status, 303);
  assert.equal(logoutRes.headers.get('location'), '/admin');
  assert.ok((logoutRes.headers.get('set-cookie') ?? '').includes('Max-Age=0'));
}

async function verifyEmailBinding() {
  step('Cloudflare send_email binding (EMAIL): welcome, new-device login, verify-email, password-hint, request-otp');
  const { masterPasswordHash } = await register();
  const login = await api('/identity/connect/token', {
    form: {
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: randomUUID(),
      deviceName: 'e2e-email-binding',
    },
  });
  const token = login.access_token;
  await api('/api/accounts/verify-email', { method: 'POST', token });
  await api('/api/accounts/password-hint', { json: { email } });
  await api('/api/accounts/request-otp', { method: 'POST', token });
  await new Promise((r) => setTimeout(r, 200));
}

if (BASE_URL) {
  console.log(`Testing ${BASE_URL}`);
  if (NO_R2_CHECK_ONLY) {
    await verifyWithoutR2();
    console.log('Opt-in R2 check passed');
  } else if (EMAIL_SMTP_CHECK) {
    await verifyEmailSmtp();
    console.log('SMTP email checks passed');
  } else if (EMAIL_BINDING_CHECK) {
    await verifyEmailBinding();
    console.log('Cloudflare send_email binding checks passed');
  } else if (ADMIN_CHECK) {
    await verifyAdminPage();
    console.log('Admin panel checks passed');
  } else {
    const { masterPasswordHash, publicKey } = await register();
    await tokens(masterPasswordHash);
    await cli();
    await twoFactor(masterPasswordHash);
    await accountManagement(masterPasswordHash, publicKey);
    console.log('All checks passed');
  }
} else {
  await testLocalWorker();
}
