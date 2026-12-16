import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

export const assets = new Map([
  ['style.css', 'text/css; charset=utf-8'],
  ['favicon.png', 'image/png'], ['hero.webp', 'image/webp'], ['wheel.webp', 'image/webp'],
  ['handbuilding.webp', 'image/webp'], ['glazing.webp', 'image/webp'],
].map(([file, type]) => {
  const url = new URL(`../public/${file}`, import.meta.url);
  const body = readFileSync(url);
  return [`/assets/${file}`, {
    type, body, etag: `"${createHash('sha256').update(body).digest('base64url')}"`,
    modified: Math.floor(statSync(url).mtimeMs / 1000) * 1000,
  }];
}));
assets.set('/favicon.ico', assets.get('/assets/favicon.png'));

// Assemble two self-contained scripts so that each page can pin a single hash.
function script(path, entry) {
  const sources = ['./client-common.js', entry].map(file => new URL(file, import.meta.url));
  const body = Buffer.concat(sources.map(url => readFileSync(url)));
  const digest = createHash('sha384').update(body).digest('base64');
  assets.set(path, {
    type: 'text/javascript; charset=utf-8', body, etag: `"${digest}"`,
    modified: Math.floor(Math.max(...sources.map(url => statSync(url).mtimeMs)) / 1000) * 1000,
  });
  return { path, integrity: 'sha384-' + digest };
}

export const appScript = script('/assets/app.js', '../public/app.js');
export const adminScript = script('/admin/client.js', './client-admin.js');
