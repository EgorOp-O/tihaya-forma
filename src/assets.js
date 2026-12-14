import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

export const assets = new Map([
  ['style.css', 'text/css; charset=utf-8'], ['app.js', 'text/javascript; charset=utf-8'],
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

const scriptPath = '/assets/app.js';
export const appScript = {
  path: scriptPath,
  integrity: `sha384-${createHash('sha384').update(assets.get(scriptPath).body).digest('base64')}`,
};
