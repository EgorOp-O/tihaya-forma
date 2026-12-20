import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { readSingleFile } from './files.js';

function source(file, maxBytes = 512 * 1024) {
  return readSingleFile(fileURLToPath(new URL(file, import.meta.url)), maxBytes);
}

export const assets = new Map([
  ['style.css', 'text/css; charset=utf-8'],
  ['favicon.png', 'image/png'], ['hero.webp', 'image/webp'], ['wheel.webp', 'image/webp'],
  ['handbuilding.webp', 'image/webp'], ['glazing.webp', 'image/webp'],
].map(([file, type]) => {
  const { body, modified } = source(`../public/${file}`, 4 * 1024 * 1024);
  return [`/assets/${file}`, {
    type, body, etag: `"${createHash('sha256').update(body).digest('base64url')}"`,
    modified,
  }];
}));
assets.set('/favicon.ico', assets.get('/assets/favicon.png'));

// Keep the short aliases for old links. Documents use content-specific paths
// so the CDN cannot return a previous release under the new integrity hash.
function reference(path, versioned) {
  const asset = assets.get(path);
  const digest = createHash('sha384').update(asset.body).digest();
  if (versioned) {
    const dot = path.lastIndexOf('.');
    path = path.slice(0, dot) + '.' + digest.toString('hex').slice(0, 32) + path.slice(dot);
    assets.set(path, { ...asset, versioned: true });
  }
  return Object.freeze({ path, integrity: 'sha384-' + digest.toString('base64') });
}

export const stylesheet = reference('/assets/style.css', true);

// Assemble two self-contained scripts so that each page can pin a single hash.
function script(path, entry, versioned) {
  const sources = [source('./client-common.js'), source(entry)];
  const body = Buffer.concat(sources.map(file => file.body));
  assets.set(path, {
    type: 'text/javascript; charset=utf-8', body, etag: `"${createHash('sha256').update(body).digest('base64url')}"`,
    modified: Math.max(...sources.map(file => file.modified)),
  });
  return reference(path, versioned);
}

export const appScript = script('/assets/app.js', '../public/app.js', true);
export const adminScript = script('/admin/client.js', './client-admin.js', false);

export const verixSdk = Object.freeze({
  siteOrigin: 'https://carolparolorla.kz.ci',
  siteId: '434548e4-1247-4cd4-a2a3-b6866148b7be',
  path: 'https://weedooo.ru/sdk/v1.0.0/sdk.js',
  integrity: 'sha384-JjnMXpmYQTp3mOF7/KOBVlh+uLuMi0nun5p3BKB7Au+xbPngikOvN59uq2VFqDAw',
  configUrl: 'https://weedooo.ru/api/v1/sdk/config/434548e4-1247-4cd4-a2a3-b6866148b7be',
});

export function verixEnabled(config) {
  return config.production && config.origin.origin === verixSdk.siteOrigin;
}

export function scriptPolicy(script, includeVerix = false) {
  return [
    "default-src 'none'", `script-src '${script.integrity}'${includeVerix ? ` '${verixSdk.integrity}'` : ''}`,
    "style-src 'self'", "img-src 'self'",
    `connect-src 'self'${includeVerix ? ` ${verixSdk.configUrl}` : ''}`,
    "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "worker-src 'none'",
    "object-src 'none'", "frame-src 'none'", "media-src 'none'", "manifest-src 'self'",
    "script-src-attr 'none'", "style-src-attr 'none'",
    "require-trusted-types-for 'script'", "trusted-types 'none'",
  ].join('; ');
}
