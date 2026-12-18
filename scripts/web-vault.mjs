// Prepares ./web-vault, the static assets served with the Worker: the web vault
// release pinned in upstream.json, Vaultwarden's CSS adjustments for it, the
// images under /vw_static and the security headers Vaultwarden sends.

import { createHash } from 'node:crypto';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import Handlebars from 'handlebars';
import * as sass from 'sass';
import semver from 'semver';
import { CACHE, ROOT, download, envBool, readPin, readWranglerConfig, run } from './lib.mjs';

const MAX_ASSET_SIZE = 25 * 1024 * 1024; // Workers static assets limit per file
const TARGET = join(ROOT, 'web-vault');
const STAMP = join(CACHE, 'web-vault-installed.json');

const { webVault } = readPin();
const version = webVault.version.replace(/^v/, '');
const wranglerConfig = readWranglerConfig();
const vars = wranglerConfig.vars ?? {};

if (!isInstalled()) await install();
mkdirSync(join(TARGET, 'css'), { recursive: true });
writeFileSync(join(TARGET, 'css', 'vaultwarden.css'), renderCss());
rmSync(join(TARGET, 'vw_static'), { recursive: true, force: true });
cpSync(join(ROOT, 'src', 'static', 'images'), join(TARGET, 'vw_static'), { recursive: true });
cpSync(join(ROOT, 'src', 'static', 'admin', 'assets'), join(TARGET, 'vw_static'), { recursive: true });
const interFont = existsSync(join(TARGET, 'fonts'))
  ? readdirSync(join(TARGET, 'fonts')).find((name) => /^inter\..+\.woff2$/i.test(name))
  : null;
if (interFont) {
  copyFileSync(join(TARGET, 'fonts', interFont), join(TARGET, 'vw_static', 'inter.woff2'));
}
copyFileSync(join(TARGET, 'images', 'icon-dark.png'), join(TARGET, 'vw_static', 'vaultwarden-icon.png'));
copyFileSync(join(TARGET, 'images', 'icons', 'favicon-32x32.png'), join(TARGET, 'vw_static', 'vaultwarden-favicon.png'));
// Ensure static assets never shadow the Worker's dynamic /app-id.json route.
rmSync(join(TARGET, 'app-id.json'), { force: true });
writeFileSync(join(TARGET, '_headers'), securityHeaders());
console.log(`Web vault ${version} ready in ${relative(ROOT, TARGET)}/`);

function isInstalled() {
  try {
    if (!existsSync(join(TARGET, 'vw-version.json'))) return false;
    const installed = JSON.parse(readFileSync(STAMP, 'utf8'));
    return installed.version === version && installed.sha256 === webVault.sha256;
  } catch {
    return false;
  }
}

async function install() {
  const name = `vwcf_web_${webVault.version}.tar.gz`;
  const archive = join(CACHE, name);
  mkdirSync(CACHE, { recursive: true });
  if (!existsSync(archive) || sha256(readFileSync(archive)) !== webVault.sha256) {
    console.log(`Downloading web vault ${version}`);
    const url = `https://github.com/vwcf/vwcf_web_builds/releases/download/${webVault.version}/${name}`;
    const data = await download(url);
    if (sha256(data) !== webVault.sha256) throw new Error(`${name} does not match the sha256 in upstream.json`);
    writeFileSync(archive, data);
  }

  // The archive contains a single `web-vault` folder. Validate entries before extracting
  // to reject symlinks, hardlinks, device nodes, absolute paths, and `..` traversal.
  rmSync(STAMP, { force: true });
  const extract = mkdtempSync(join(CACHE, 'web-vault-extract-'));
  try {
    const relArchive = join('..', name);
    validateTarArchive(relArchive, extract, 'web-vault');
    run('tar', ['-xzf', relArchive], { cwd: extract });
    const extracted = join(extract, 'web-vault');
    for (const file of walk(extracted)) {
      // Source maps are not needed, and some are larger than an asset may be
      if (file.endsWith('.map')) rmSync(file);
      else if (statSync(file).size > MAX_ASSET_SIZE) throw new Error(`${file} is larger than 25 MiB`);
    }

    rmSync(TARGET, { recursive: true, force: true });
    cpSync(extracted, TARGET, { recursive: true });
  } finally {
    rmSync(extract, { recursive: true, force: true });
  }
  writeFileSync(STAMP, JSON.stringify({ version, sha256: webVault.sha256 }));
}

function validateTarArchive(archivePath, cwd, expectedPrefix) {
  const verbose = run('tar', ['-tvzf', archivePath], { cwd });
  for (const rawLine of verbose.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line) continue;
    const typeChar = line[0];
    if (typeChar !== '-' && typeChar !== 'd') {
      throw new Error(`Refusing archive with unsupported entry type (${typeChar}): ${line}`);
    }
  }
  const listing = run('tar', ['-tzf', archivePath], { cwd });
  for (const rawEntry of listing.split(/\r?\n/)) {
    const entry = rawEntry.replace(/\r$/, '');
    if (!entry) continue;
    if (entry.startsWith('/') || entry.includes('\\') || /^[A-Za-z]:/.test(entry)) {
      throw new Error(`Refusing archive with unsafe path: ${entry}`);
    }
    const clean = entry.replace(/^\.\//, '');
    const parts = clean.split('/');
    if (parts.includes('..')) {
      throw new Error(`Refusing archive with path traversal entry: ${entry}`);
    }
    if (expectedPrefix && clean !== expectedPrefix && !clean.startsWith(`${expectedPrefix}/`)) {
      throw new Error(`Refusing archive entry outside ${expectedPrefix}/: ${entry}`);
    }
  }
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(path);
    else yield path;
  }
}

function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

// Port of upstream's `vaultwarden_css` (src/api/web.rs), rendered at build time.
// Features vwcf does not support yet are hidden.
function renderCss() {
  const dir = join(ROOT, 'src', 'static', 'templates', 'scss');
  const hbs = Handlebars.create();
  hbs.registerHelper('not', (value) => !value);
  hbs.registerHelper('or', (...values) => values.slice(0, -1).some(Boolean));
  hbs.registerHelper('webver', (range) => semver.satisfies(version, range));
  hbs.registerPartial('scss/user.vaultwarden.scss', readFileSync(join(dir, 'user.vaultwarden.scss.hbs'), 'utf8'));

  const signupsAllowed = envBool(vars, 'SIGNUPS_ALLOWED', true);
  const whitelist = String(process.env.SIGNUPS_DOMAINS_WHITELIST ?? vars.SIGNUPS_DOMAINS_WHITELIST ?? '').trim();
  const domain = String(process.env.DOMAIN ?? vars.DOMAIN ?? '').trim();
  const webauthnSupported = (() => {
    if (!domain) return true;
    try {
      const host = new URL(domain).hostname;
      return Boolean(host) && !host.startsWith('[') && !/^\d+(?:\.\d+){3}$/.test(host);
    } catch {
      return false;
    }
  })();
  const yubicoClientId = String(process.env.YUBICO_CLIENT_ID ?? vars.YUBICO_CLIENT_ID ?? '').trim();
  const smtpHost = String(process.env.SMTP_HOST ?? vars.SMTP_HOST ?? '').trim();
  const hasEmailBinding = Array.isArray(wranglerConfig.send_email) && wranglerConfig.send_email.some((b) => b?.name === 'EMAIL');
  const mailEnabled = envBool(vars, '_ENABLE_SMTP', true) && (Boolean(smtpHost) || hasEmailBinding);
  const mail2faEnabled = envBool(vars, '_ENABLE_EMAIL_2FA', mailEnabled);

  const template = hbs.compile(readFileSync(join(dir, 'vaultwarden.scss.hbs'), 'utf8'), { noEscape: true });
  const scss = template({
    email_change_allowed: envBool(vars, 'EMAIL_CHANGE_ALLOWED', true),
    emergency_access_allowed: false,
    load_user_scss: true,
    mail_2fa_enabled: mail2faEnabled,
    mail_enabled: mailEnabled,
    sends_allowed: envBool(vars, 'SENDS_ALLOWED', true),
    remember_2fa_disabled: envBool(vars, 'DISABLE_2FA_REMEMBER', false),
    password_hints_allowed: envBool(vars, 'PASSWORD_HINTS_ALLOWED', true),
    signup_disabled: !signupsAllowed && !whitelist && (mailEnabled || !envBool(vars, 'INVITATIONS_ALLOWED', true)),
    sso_enabled: false,
    sso_only: false,
    webauthn_2fa_supported: webauthnSupported,
    yubico_enabled: envBool(vars, '_ENABLE_YUBICO', true) && Boolean(yubicoClientId),
  });
  // vwcf-specific overrides: hide Bitwarden onboarding checklist and unsupported organization creation
  const vwcfOverrides = `
app-vault-onboarding,
li.filter-option:has(a[href="#/create-organization"]),
a[routerlink="/create-organization"] {
  display: none !important;
}
`;
  return sass.compileString(scss + vwcfOverrides, { style: 'compressed' }).css;
}

function validateHeaderToken(name, value, { allowWhitespace = true } = {}) {
  if (/[\x00-\x1f\x7f;]/.test(value) || (!allowWhitespace && /\s/.test(value))) {
    throw new Error(`Invalid ${name}: contains disallowed control, newline, or delimiter characters`);
  }
  return value.trim();
}

// Port of upstream's `AppHeaders` fairing (src/util.rs) for the static files.
function securityHeaders() {
  const iconService = String(process.env.ICON_SERVICE ?? vars.ICON_SERVICE ?? 'bitwarden').trim();
  const knownIconServices = {
    bitwarden: 'https://icons.bitwarden.net/{}/icon.png',
    duckduckgo: 'https://icons.duckduckgo.com/ip3/{}.ico',
    google: 'https://www.google.com/s2/favicons?domain={}&sz=32',
  };
  let iconServiceUrl = knownIconServices[iconService];
  if (!iconServiceUrl) {
    validateHeaderToken('ICON_SERVICE', iconService, { allowWhitespace: false });
    if (!/^https?:\/\//i.test(iconService)) {
      throw new Error('Invalid ICON_SERVICE: custom service must use http:// or https://');
    }
    iconServiceUrl = iconService;
  }
  let iconServiceCsp = iconServiceUrl.split('{')[0];
  if (iconService === 'google') iconServiceCsp += ' https://*.gstatic.com/favicon';
  const allowedIframeAncestors = validateHeaderToken(
    'ALLOWED_IFRAME_ANCESTORS',
    String(process.env.ALLOWED_IFRAME_ANCESTORS ?? vars.ALLOWED_IFRAME_ANCESTORS ?? ''),
  );
  const allowedConnectSrc = validateHeaderToken(
    'ALLOWED_CONNECT_SRC',
    String(process.env.ALLOWED_CONNECT_SRC ?? vars.ALLOWED_CONNECT_SRC ?? ''),
  );

  const csp = [
    "default-src 'none'",
    "font-src 'self'",
    "manifest-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
    "media-src 'self'",
    "object-src 'self' blob:",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self' 'unsafe-inline'",
    "child-src 'self' https://*.duosecurity.com https://*.duofederal.com",
    "frame-src 'self' https://*.duosecurity.com https://*.duofederal.com",
    `frame-ancestors 'self' chrome-extension://nngceckbapebfimnlniiiahkandclblb chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh moz-extension://* ${allowedIframeAncestors}`,
    `img-src 'self' data: https://haveibeenpwned.com ${iconServiceCsp}`,
    `connect-src 'self' https://api.pwnedpasswords.com https://api.2fa.directory https://app.simplelogin.io/api/ https://app.addy.io/api/ https://api.fastmail.com/ https://api.forwardemail.net ${allowedConnectSrc}`,
  ]
    .map((directive) => directive.trim())
    .join('; ');

  const permissions = [
    'accelerometer',
    'ambient-light-sensor',
    'autoplay',
    'battery',
    'camera',
    'display-capture',
    'document-domain',
    'encrypted-media',
    'execution-while-not-rendered',
    'execution-while-out-of-viewport',
    'fullscreen',
    'geolocation',
    'gyroscope',
    'keyboard-map',
    'magnetometer',
    'microphone',
    'midi',
    'payment',
    'picture-in-picture',
    'screen-wake-lock',
    'sync-xhr',
    'usb',
    'web-share',
    'xr-spatial-tracking',
  ]
    .map((feature) => `${feature}=()`)
    .join(', ');

  const connectors = [
    'duo-redirect-connector',
    'proxy-cookie-redirect-connector',
    'redirect-connector',
    'sso-connector',
    'webauthn-connector',
    'webauthn-fallback-connector',
    'webauthn-mobile-connector',
  ];
  const connectorBlocks = connectors
    .flatMap((name) => [`/${name}`, `/${name}.html`])
    .map((path) => `${path}\n  ! Content-Security-Policy\n  ! X-Frame-Options`)
    .join('\n\n');

  return `/*
  Permissions-Policy: ${permissions}
  Referrer-Policy: same-origin
  X-Content-Type-Options: nosniff
  X-Robots-Tag: noindex, nofollow
  X-XSS-Protection: 0
  Cross-Origin-Resource-Policy: same-origin
  Content-Security-Policy: ${csp}
  X-Frame-Options: SAMEORIGIN

/*.svg
  Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none'

${connectorBlocks}
`;
}
