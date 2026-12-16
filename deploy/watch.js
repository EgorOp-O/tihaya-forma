import { X509Certificate } from 'node:crypto';
import { statfsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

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
const origin = new URL(env.WATCH_ORIGIN);
if (origin.protocol !== 'https:' || origin.href !== origin.origin + '/') throw new Error('Invalid public origin');
const response = await fetch(new URL('/healthz', origin), { signal: AbortSignal.timeout(12000), redirect: 'error' });
check(response.status === 200 && (await response.json()).status === 'ok', 'Public HTTPS unavailable');
