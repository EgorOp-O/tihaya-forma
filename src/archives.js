import { randomUUID } from 'node:crypto';
import { createReadStream, readFileSync, statfsSync } from 'node:fs';
import { link, open, rm } from 'node:fs/promises';
import { dirname, isAbsolute, join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { assertPrivateLocation } from './config.js';
import { loadRecipient } from './contacts.js';
import { createBackup, privateDir } from './db.js';

export function archiveRecipient(destination, publicKeyFile, fingerprint) {
  if (!destination || !isAbsolute(destination) || !destination.endsWith('.age')
    || !publicKeyFile || !isAbsolute(publicKeyFile) || !/^[a-f0-9]{64}$/i.test(fingerprint ?? '')) {
    throw new Error('Укажите абсолютный путь к новому файлу .age, абсолютный путь к открытому ключу и его SHA-256.');
  }
  assertPrivateLocation(dirname(destination));
  return loadRecipient({ contactsPublicFile: publicKeyFile, contactsFingerprint: fingerprint.toLowerCase(), contactsRequirePq: true });
}

export async function writeArchive(destination, recipient, source) {
  const directory = dirname(destination);
  const temporary = join(directory, `.forma-archive-${randomUUID()}.partial`);
  let file;
  try {
    privateDir(directory);
    const encrypted = await recipient.encrypter.encrypt(Readable.toWeb(source));
    file = await open(temporary, 'wx', 0o600);
    await pipeline(Readable.fromWeb(encrypted), file.createWriteStream({ flush: true }));
    // Publish the completed ciphertext without replacing an existing file.
    await link(temporary, destination);
  } finally {
    source.destroy();
    if (file) {
      try { await file.close(); }
      finally { await rm(temporary, { force: true }); }
    }
  }
}

function requireArchiveMount(config) {
  const error = new Error('Для снимка нужен изолированный tmpfs без подкачки. Используйте manage-service.sh backup:archive.');
  if (!config.protectedCredentials || process.platform !== 'linux'
    || process.env.TMPDIR !== '/tmp' || process.env.SQLITE_TMPDIR !== '/tmp'
    || statfsSync('/tmp').type !== 0x01021994) throw error; // TMPFS_MAGIC
  const mounts = readFileSync('/proc/self/mountinfo', 'utf8').split('\n')
    .filter(line => line.split(' ')[4] === '/tmp');
  if (mounts.length !== 1) throw error;
  const [type, , options] = mounts[0].split(' - ')[1].split(' ');
  if (type !== 'tmpfs' || !options?.split(',').includes('noswap')) throw error;
}

export async function writeBackupArchive(config, masterKey, destination, archiveKey, contactsKey) {
  requireArchiveMount(config);
  const staging = join('/tmp', `forma-backup-${randomUUID()}`);
  privateDir(staging);
  try {
    const snapshot = await createBackup(config.dataDir, masterKey, staging, contactsKey);
    await writeArchive(destination, archiveKey, createReadStream(snapshot));
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}
