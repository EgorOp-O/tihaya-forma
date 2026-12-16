import { X509Certificate } from 'node:crypto';
import { statSync, statfsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { day, snapshots, fresh } from './snapshot-files.js';

const env = process.env;
const dir = '/var/lib/forma-snapshots';
const latest = snapshots(dir).at(-1);
function check(ok, reason) {
  if (!ok) {
    console.error(reason);
    process.exitCode = 1;
  }
}
check(fresh(latest) && statSync(join(dir, latest)).size > 1024, 'Snapshot missing or older than 24h');
for (const path of [dir, env.APP_DATA_DIR]) {
  const fs = statfsSync(path);
  check(fs.bavail > fs.blocks * 0.1, 'Less than 10% space available');
}
for (const path of [env.TLS_CERT_FILE, env.ADMIN_TLS_CERT_FILE, env.ADMIN_TLS_CA_FILE].filter(Boolean)) {
  const cert = new X509Certificate(readFileSync(path));
  check(cert.validFromDate <= new Date() && cert.validToDate.getTime() > Date.now() + 7 * day,
    'Certificate outside expected lifetime');
}
const origin = new URL(env.WATCH_ORIGIN);
if (origin.protocol !== 'https:' || origin.href !== origin.origin + '/') throw new Error('Invalid public origin');
const response = await fetch(new URL('/healthz', origin), { signal: AbortSignal.timeout(12000), redirect: 'error' });
check(response.status === 200 && (await response.json()).status === 'ok', 'Public HTTPS unavailable');
