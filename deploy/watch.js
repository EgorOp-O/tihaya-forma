import { X509Certificate } from 'node:crypto';
import { statfsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { checkPublicPages } from './public-check.js';

const day = 86400000;

const env = process.env;
function check(ok, reason) {
  if (!ok) {
    console.error(reason);
    process.exitCode = 1;
  }
}
for (const path of ['/', env.APP_DATA_DIR]) {
  const fs = statfsSync(path);
  check(fs.bavail > fs.blocks * 0.1, 'Less than 10% space available');
}
for (const name of ['origin.pem', 'admin.pem', 'ca.pem']) {
  const path = join(env.CREDENTIALS_DIRECTORY, name);
  const cert = new X509Certificate(readFileSync(path));
  check(cert.validFromDate <= new Date() && cert.validToDate.getTime() > Date.now() + 7 * day,
    'Certificate outside expected lifetime');
}
const pages = await checkPublicPages(new URL(env.WATCH_ORIGIN));
console.info(JSON.stringify({ event: 'public_check', at: new Date().toISOString(), pages }));
check(pages.every(page => page.ok), 'Public HTTPS check failed');
