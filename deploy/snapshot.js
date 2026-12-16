import { randomUUID } from 'node:crypto';
import { statfsSync } from 'node:fs';
import { join } from 'node:path';
import { getOtpKey } from '../src/auth.js';
import { loadConfig, requireUnprivileged } from '../src/config.js';
import { loadRecipient } from '../src/contacts.js';
import { holdStorageLease } from '../src/db.js';
import { archiveRecipient, writeBackupArchive } from '../src/archives.js';
import { prune, snapshotName } from './snapshot-files.js';

const config = loadConfig();
requireUnprivileged(config);
const { STATE_DIRECTORY: folder, TMPDIR: staging, BACKUP_PUBLIC_FILE: file, BACKUP_PUBLIC_SHA256: digest } = process.env;
if (!config.production || !config.protectedCredentials || statfsSync(staging).type !== 0x01021994) {
  throw new Error('Production credentials and tmpfs staging required');
}
const output = join(folder, snapshotName(Date.now(), randomUUID()));
const recipient = archiveRecipient(output, file, digest);
const contacts = loadRecipient(config);
if (contacts.id === recipient.id) throw new Error('Choose a separate backup recipient');
const lease = holdStorageLease(config.dataDir);
try {
  await writeBackupArchive(config.dataDir, getOtpKey(config), output, recipient, contacts);
  prune(folder);
} finally { lease.close(); }
