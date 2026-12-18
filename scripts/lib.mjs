import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CACHE = join(ROOT, '.cache');
export const DIST = join(ROOT, 'dist');
export const PIN_FILE = join(ROOT, 'upstream.json');

export function readPin() {
  return JSON.parse(readFileSync(PIN_FILE, 'utf8'));
}

/** Reads the package version from Cargo.toml. */
export function readCargoVersion() {
  const cargo = readFileSync(join(ROOT, 'Cargo.toml'), 'utf8');
  const match = cargo.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error('Could not find package version in Cargo.toml');
  return match[1];
}

/** Computes a deterministic SHA-256 over the source files that determine a release bundle. */
export function computeSourceHash() {
  const hash = createHash('sha256');
  const roots = [
    'Cargo.toml',
    'Cargo.lock',
    'rust-toolchain.toml',
    'upstream.json',
    'wrangler.jsonc',
    'scripts/web-vault.mjs',
    'resources/d1-indexes.sql',
    'migrations',
    'src',
  ];
  const files = [];

  function walk(abs) {
    for (const entry of readdirSync(abs, { withFileTypes: true })) {
      const next = join(abs, entry.name);
      if (entry.isDirectory()) walk(next);
      else files.push(next);
    }
  }

  for (const rel of roots) {
    const abs = join(ROOT, rel);
    if (!existsSync(abs)) continue;
    if (rel === 'migrations' || rel === 'src') walk(abs);
    else files.push(abs);
  }

  files.sort((a, b) => relative(ROOT, a).replaceAll('\\', '/').localeCompare(relative(ROOT, b).replaceAll('\\', '/')));

  for (const file of files) {
    const rel = relative(ROOT, file).replaceAll('\\', '/');
    hash.update(rel);
    hash.update('\0');
    hash.update(readFileSync(file));
    hash.update('\0');
  }
  return hash.digest('hex');
}

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function run(cmd, args, options = {}) {
  return execFileSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...options });
}

/** Runs the project's wrangler, without a shell. */
export function wrangler(args, options = {}) {
  const bin = join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  return run(process.execPath, [bin, ...args], { cwd: ROOT, ...options });
}

/** Reads wrangler.jsonc as JSON, so build-time output matches the deployed configuration. */
export function readWranglerConfig() {
  const text = readFileSync(join(ROOT, 'wrangler.jsonc'), 'utf8');
  // Drop comments that start a line, the only kind wrangler.jsonc uses
  const json = text.replace(/^\s*\/\/.*$/gm, '').replace(/,(\s*[}\]])/g, '$1');
  return JSON.parse(json);
}

/** Reads `vars` from wrangler.jsonc, so build-time output matches the deployed configuration. */
export function readWranglerVars() {
  return readWranglerConfig().vars ?? {};
}

export function parseJsonLoose(text) {
  const match = /^\s*[{\[]/m.exec(text);
  if (!match) throw new Error('No JSON payload in output');
  return JSON.parse(text.slice(match.index));
}

export function envBool(vars, name, fallback) {
  const value = process.env[name] ?? vars[name];
  return value === undefined ? fallback : String(value).toLowerCase() === 'true';
}

/**
 * Extracts `WORKER_<NAME>` entries from a JSON object string (such as GitHub Actions
 * `toJSON(vars)` or `toJSON(secrets)`), stripping the `WORKER_` prefix while preserving
 * exact key casing (including double-underscore settings like `WORKER__ENABLE_SMTP`).
 */
export function extractWorkerPrefixed(jsonText, reserved = new Set()) {
  const raw = (jsonText ?? '').trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};

  const out = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (!key.startsWith('WORKER_') || key.length <= 'WORKER_'.length) continue;
    if (reserved.has(key)) continue;
    if (value === null || value === undefined) continue;
    const text = String(value);
    if (text === '') continue;
    out[key.slice('WORKER_'.length)] = text;
  }
  return out;
}

export async function download(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}
