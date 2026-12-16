import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, renameSync, unlinkSync, existsSync, lstatSync, realpathSync } from 'node:fs';
import { dirname, join, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID, createHash } from 'node:crypto';
import { Decrypter, armor } from 'age-encryption';
import { windowsProtect } from '../src/windows-secrets.js';
import { timestamp, fresh, prune } from '../deploy/snapshot-files.js';

const base = dirname(fileURLToPath(import.meta.url));
const options = JSON.parse(readFileSync(join(base, 'pull.json'), 'utf8'));
const { host, port, ssh, identity, knownHosts, folder, keys, python } = options;
if (!/^[a-z0-9_-]+@[a-zA-Z0-9.-]+$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535 ||
    ![ssh, identity, knownHosts, folder, keys, python].every(isAbsolute) || realpathSync(folder) !== folder) {
  throw new Error('Invalid local settings');
}

function remote(command, maxBuffer) {
  return execFileSync(ssh, ['-F', 'NUL', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
    '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'StrictHostKeyChecking=yes',
    '-o', 'UserKnownHostsFile=' + knownHosts, '-o', 'ConnectTimeout=10',
    '-i', identity, '-p', String(port), host, command],
  { maxBuffer, timeout: 90000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
}

async function restoreChecker() {
  const key = new Decrypter();
  const code = windowsProtect(readFileSync(join(keys, 'backup.code.dpapi')), 'unprotect');
  try { key.addPassphrase(code.toString('utf8').trim()); } finally { code.fill(0); }
  const bytes = readFileSync(join(keys, 'backup-private.age'));
  const unlocked = await key.decrypt(bytes.toString('utf8', 0, 5) === '-----' ? armor.decode(bytes.toString()) : bytes);
  const dec = new Decrypter();
  try { dec.addIdentity(Buffer.from(unlocked).toString().trim()); } finally { unlocked.fill(0); }
  return async sealed => {
    const plain = await dec.decrypt(sealed);
    try {
      execFileSync(python, ['-I', join(base, 'restore_check.py')], {
        input: plain, stdio: ['pipe', 'ignore', 'pipe'], timeout: 60000, windowsHide: true,
      });
    } finally { plain.fill(0); }
  };
}

async function run() {
  const path = '/var/lib/forma-snapshots';
  const lines = remote('sudo -n /usr/bin/find ' + path + " -maxdepth 1 -type f -name 'snapshot-*.sqlite.age' -printf '%f\\n'", 131072)
    .toString().trim().split('\n').sort();
  if (!fresh(lines.at(-1)) || lines.length > 200 || lines.some(name => !Number.isFinite(timestamp(name)))) {
    throw new Error('Snapshot set is empty, unexpected or stale');
  }
  let check;
  let received = 0;
  for (const name of lines.reverse()) {
    const target = join(folder, name);
    if (existsSync(target)) {
      if (!lstatSync(target).isFile()) throw new Error('Invalid destination');
      if (name === lines[0]) {
        check ??= await restoreChecker();
        await check(readFileSync(target));
      }
      continue;
    }
    const sealed = remote('sudo -n /usr/bin/cat ' + path + '/' + name, 96 * 1024 * 1024);
    check ??= await restoreChecker();
    await check(sealed);
    const tmp = join(folder, randomUUID() + '.partial');
    writeFileSync(tmp, sealed, { flag: 'wx', flush: true, mode: 0o600 });
    try {
      if (!readFileSync(tmp).equals(sealed)) throw new Error('Write mismatch');
      renameSync(tmp, target);
    } finally { if (existsSync(tmp)) unlinkSync(tmp); }
    received++;
  }
  prune(folder);
  const latest = lines[0];
  const digest = createHash('sha256').update(readFileSync(join(folder, latest))).digest('hex');
  writeFileSync(join(folder, 'last-success.json'), JSON.stringify({ verifiedAt: new Date(), latest, digest }));
  console.log('Verified latest archive in memory. Newly saved:', received);
}
run().catch(() => {
  console.error('Snapshot transfer or verification failed.');
  process.exitCode = 1;
});
