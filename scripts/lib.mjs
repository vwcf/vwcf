import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CACHE = join(ROOT, '.cache');
export const PIN_FILE = join(ROOT, 'upstream.json');

export function readPin() {
  return JSON.parse(readFileSync(PIN_FILE, 'utf8'));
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

export function envBool(vars, name, fallback) {
  const value = process.env[name] ?? vars[name];
  return value === undefined ? fallback : String(value).toLowerCase() === 'true';
}

export async function download(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}
