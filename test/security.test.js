import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { getOtpKey, provisionAdmin, reserveLoginAttempt } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { activeSession, changeStatus, insertBooking, insertPublicBooking, listBookings, openDatabase, saveSession, transaction } from '../src/db.js';
import { createBookingLimiter } from '../src/limits.js';
import { bookingKey, seal, sessionKey, unseal } from '../src/secrets.js';

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-security-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  return directory;
}

function localConfig(directory) {
  return loadConfig({ APP_MODE: 'local', APP_DATA_DIR: join(directory, 'storage') });
}

test('authenticated encryption rejects altered contacts and the wrong booking context', () => {
  const key = bookingKey(randomBytes(32));
  const context = 'booking:first';
  const ciphertext = seal('contact@example.com', context, key);
  assert.equal(unseal(ciphertext, context, key), 'contact@example.com');
  assert.throws(() => unseal(ciphertext, 'booking:second', key));
  const altered = Buffer.from(ciphertext, 'base64url');
  altered[altered.length - 1] ^= 1;
  assert.throws(() => unseal(altered.toString('base64url'), context, key));
});

test('public request rate is bounded across clients and IPv6 addresses share their network budget', () => {
  const take = createBookingLimiter();
  const now = 1000;
  for (let i = 1; i <= 8; i++) assert.equal(take(`2001:db8:20:30::${i}`, now), 0);
  assert.equal(take('2001:db8:20:30:1::1', now), 600);
  assert.equal(take('2001:db8:20:31::1', now), 0);
  assert.equal(take('192.0.2.1', now), 0);
  for (let i = 0; i < 1014; i++) assert.equal(take(`2001:db8:${(i + 256).toString(16)}::1`, now), 0);
  assert.equal(take('192.0.2.2', now), 600);
  assert.equal(take('2001:db8:20:30::1', now + 600000), 0);
});

test('data directory cannot resolve through an alias into the repository', async t => {
  const directory = await temporaryDirectory(t);
  const alias = join(directory, 'project');
  await symlink(fileURLToPath(new URL('../', import.meta.url)), alias, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => loadConfig({ APP_MODE: 'local', APP_DATA_DIR: join(alias, 'private-data') }), /вне репозитория/);
});

test('login attempts remain limited after the database reopens', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const first = openDatabase(config.dataDir, key);
  const start = Date.now();
  try {
    for (let attempt = 0; attempt < 6; attempt++) assert.equal(reserveLoginAttempt(first.db, start), 0);
  } finally {
    first.db.close();
  }
  const second = openDatabase(config.dataDir, key);
  try {
    assert.equal(reserveLoginAttempt(second.db, start + 3000), 597);
    assert.equal(reserveLoginAttempt(second.db, start + 10 * 60 * 1000), 0);
  } finally {
    second.db.close();
  }
});

test('accepted booking limit persists and rejects a new write atomically', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const now = Date.now();
  const fixture = { workshop: 'wheel', name: 'Проверка', email: 'limit@example.com', guests: 1, comment: '', createdAt: now };
  const first = openDatabase(config.dataDir, key);
  try {
    transaction(first.db, () => {
      for (let i = 0; i < 160; i++) {
        const id = i.toString(16).padStart(16, '0');
        insertBooking(first.db, first.contactsKey, { id, ...fixture });
      }
    });
  } finally {
    first.db.close();
  }
  const second = openDatabase(config.dataDir, key);
  try {
    const request = { id: 'fe00000000000000', ...fixture };
    assert.equal(insertPublicBooking(second.db, second.contactsKey, request, now + 1000), 599);
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM bookings').get().total, 160);
    assert.equal(insertPublicBooking(second.db, second.contactsKey, request, now + 600001), 0);
  } finally {
    second.db.close();
  }
});

test('administrative session is signed, bound to its IP and expires on schedule', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const rootKey = getOtpKey(config);
  const key = sessionKey(rootKey);
  const { db } = openDatabase(config.dataDir, rootKey);
  try {
    const username = 'session-fixture';
    await provisionAdmin(db, rootKey, username, false);
    const hash = randomBytes(32).toString('hex');
    const ip = '192.0.2.1';
    const now = Date.now();
    saveSession(db, key, { hash, username, ip, expiresAt: now + 60000 });
    assert.deepEqual(activeSession(db, key, hash, ip, now), { hash, username });
    assert.equal(activeSession(db, key, hash, '192.0.2.2', now), null);
    assert.equal(activeSession(db, key, hash, ip, now + 60000), null);
    db.prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?').run(now + 120000, hash);
    assert.equal(activeSession(db, key, hash, ip, now), null);
    assert.deepEqual(changeStatus(db, key, '0123456789abcdef', 'confirmed', 1, { hash, username }, ip), { error: 401 });
  } finally {
    db.close();
  }
});

test('migration preserves bookings and audit history while removing plaintext contacts', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const path = join(config.dataDir, 'studio.sqlite');
  const id = '1023456789abcdef';
  const contacts = { name: 'Пользователь проверки', email: 'legacy-check@example.com', comment: 'Замечание для проверки' };
  const { db: legacy } = openDatabase(config.dataDir, key);
  try {
    await provisionAdmin(legacy, key, 'audit-admin', false);
    legacy.exec(`
      PRAGMA secure_delete = OFF;
      DELETE FROM key_verifier;
      ALTER TABLE sessions DROP COLUMN integrity_tag;
      ALTER TABLE bookings DROP COLUMN contact_ciphertext;
      ALTER TABLE bookings ADD COLUMN name TEXT NOT NULL DEFAULT '';
      ALTER TABLE bookings ADD COLUMN email TEXT NOT NULL DEFAULT '';
      ALTER TABLE bookings ADD COLUMN comment TEXT NOT NULL DEFAULT '';
    `);
    legacy.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?)').run('legacy-session', 'audit-admin', '192.0.2.1', Date.now() + 60000);
    legacy.prepare(`INSERT INTO bookings (id, workshop, guests, status, version, created_at, name, email, comment)
      VALUES (?, 'wheel', 1, 'confirmed', 2, 1000, ?, ?, ?)`).run(id, contacts.name, contacts.email, contacts.comment);
    legacy.prepare(`INSERT INTO booking_history (booking_id, username, from_status, to_status, changed_at)
      VALUES (?, 'audit-admin', 'new', 'confirmed', 1000)`).run(id);
  } finally {
    legacy.close();
  }
  assert.equal((await readFile(path)).includes(Buffer.from(contacts.email)), true);
  assert.throws(() => openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);

  const { db, contactsKey } = openDatabase(config.dataDir, key);
  try {
    const [booking] = listBookings(db, contactsKey, 'confirmed', 1).bookings;
    assert.deepEqual(booking, { id, workshop: 'Гончарный круг', guests: 1, status: 'confirmed', version: 2, createdAt: 1000, ...contacts });
    assert.equal(db.prepare('SELECT to_status FROM booking_history WHERE booking_id = ?').get(id).to_status, 'confirmed');
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
    assert.equal(db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'email'), false);
    assert.equal(db.prepare('SELECT count(*) AS total FROM sessions').get().total, 0);
  } finally {
    db.close();
  }
  assert.throws(() => openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);
  const bytes = await readFile(path);
  for (const value of Object.values(contacts)) assert.equal(bytes.includes(Buffer.from(value)), false);
});
