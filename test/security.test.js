import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { chmod, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Secret, TOTP } from 'otpauth';
import { createStorageKey, getOtpKey, login, provisionAdmin, readAdminName, reserveLoginAttempt } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { activeSession, changeStatus, createBackup, insertBooking, insertPublicBooking, listBookings,
  openDatabase, privateDir, saveSession, transaction } from '../src/db.js';
import { createBookingLimiter, createConnectionLimiter, createRateLimiter } from '../src/limits.js';
import { adminLookup, bookingKey, seal, sessionKey, unseal } from '../src/secrets.js';

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-security-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  return directory;
}

function localConfig(directory) {
  return loadConfig({ APP_MODE: 'local', APP_DATA_DIR: join(directory, 'storage') });
}

test('a verified backup restores encrypted bookings and history without carrying over active sessions', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const master = getOtpKey(config);
  const signingKey = sessionKey(master);
  const { db, contactsKey } = openDatabase(config.dataDir, master);
  const backups = join(directory, 'backups');
  const username = 'backup-fixture';
  const id = '1234567890abcdef';
  const email = 'backup-fixture@example.invalid';
  const login = { hash: 'fixture-session-hash', username: adminLookup(master, username),
    ip: '127.0.0.1', expiresAt: Date.now() + 1800000 };
  try {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0');
    await provisionAdmin(db, master, username, false);
    insertBooking(db, contactsKey, { id, workshop: 'wheel', name: 'Пробная запись', email, guests: 1, comment: '' });
    saveSession(db, signingKey, login);
    assert.equal(changeStatus(db, signingKey, id, 'confirmed', 1, login, login.ip).version, 2);

    await assert.rejects(createBackup(config.dataDir, master, join(config.dataDir, 'backups')), /за пределами/);
    await assert.rejects(createBackup(config.dataDir, randomBytes(32), backups), /не соответствует базе/);
    assert.deepEqual(await readdir(backups), []);
    const file = await createBackup(config.dataDir, master, backups);
    const bytes = await readFile(file);
    assert.equal(bytes.includes(Buffer.from(email)), false);
    assert.equal(bytes.includes(Buffer.from(username)), false);
    assert.ok(activeSession(db, signingKey, login.hash, login.ip));
    const restored = openDatabase(dirname(file), master);
    try {
      const { bookings } = listBookings(restored.db, restored.contactsKey, 'confirmed', 1);
      assert.equal(bookings.length, 1);
      assert.equal(bookings[0].email, email);
      assert.equal(bookings[0].version, 2);
      assert.equal(restored.db.prepare('SELECT to_status FROM booking_history WHERE booking_id = ?').get(id).to_status, 'confirmed');
      assert.equal(readAdminName(restored.db, master, login.username), username);
      assert.equal(activeSession(restored.db, signingKey, login.hash, login.ip), null);
      assert.deepEqual(await readdir(dirname(file)), ['studio.sqlite']);
    } finally {
      restored.db.close();
    }
  } finally {
    db.close();
  }
});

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

test('active connections are limited per source network and a closed connection restores capacity', () => {
  const acquire = createConnectionLimiter(2);
  const first = acquire('2001:db8:20:30::1');
  const second = acquire('2001:db8:20:30::2');
  assert.ok(first && second);
  assert.equal(acquire('2001:db8:20:30::3'), null);
  assert.ok(acquire('192.0.2.1'));
  first();
  assert.ok(acquire('2001:db8:20:30::3'));
  assert.equal(acquire('2001:db8:20:30::4'), null);
});

test('separate request budgets keep the admin allowance available when public capacity is used', () => {
  const publicBudget = createRateLimiter({ interval: 10000, maxTotal: 3, perNetwork: 2 });
  const adminBudget = createRateLimiter({ interval: 10000, maxTotal: 2, perNetwork: 2 });
  assert.equal(publicBudget('192.0.2.1', 0), 0);
  assert.equal(publicBudget('192.0.2.1', 0), 0);
  assert.equal(publicBudget('192.0.2.1', 0), 10);
  assert.equal(publicBudget('192.0.2.2', 0), 0);
  assert.equal(publicBudget('192.0.2.3', 1000), 9);
  assert.equal(adminBudget('192.0.2.1', 1000), 0);
  assert.equal(publicBudget('192.0.2.3', 10000), 0);
});

test('data directory cannot resolve through an alias into the repository', async t => {
  const directory = await temporaryDirectory(t);
  const alias = join(directory, 'project');
  await symlink(fileURLToPath(new URL('../', import.meta.url)), alias, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => loadConfig({ APP_MODE: 'local', APP_DATA_DIR: join(alias, 'private-data') }), /вне репозитория/);
});

test('production encryption key can be mounted separately and must be private', async t => {
  const directory = await temporaryDirectory(t);
  const secrets = join(directory, 'secrets');
  privateDir(secrets);
  const path = join(secrets, 'storage.key');
  const env = {
    APP_MODE: 'production', APP_ORIGIN: 'https://studio.example.com', ADMIN_IP: '192.0.2.1',
    APP_DATA_DIR: join(directory, 'data'), TLS_CERT_FILE: 'cert', TLS_KEY_FILE: 'key',
    OTP_ENCRYPTION_KEY_FILE: path,
  };
  const config = loadConfig(env);
  createStorageKey(config);
  const key = getOtpKey(config);
  assert.equal(key.length, 32);
  assert.throws(() => createStorageKey(config), { code: 'EEXIST' });
  assert.ok(getOtpKey(config).equals(key));
  await writeFile(path, key.toString('hex') + '\n', { mode: 0o600 });
  assert.ok(getOtpKey(loadConfig(env)).equals(key));
  assert.ok(getOtpKey(loadConfig({ ...env, OTP_ENCRYPTION_KEY_FILE: '', OTP_ENCRYPTION_KEY: key.toString('hex') })).equals(key));
  assert.throws(() => loadConfig({ ...env, OTP_ENCRYPTION_KEY: key.toString('hex') }), /только/);
  assert.throws(() => getOtpKey(loadConfig({ ...env, APP_DATA_DIR: secrets })), /отдельно/);
  await writeFile(path, 'invalid');
  assert.throws(() => getOtpKey(loadConfig(env)), /64 hex/);
  if (process.platform !== 'win32') {
    await chmod(path, 0o644);
    assert.throws(() => getOtpKey(loadConfig(env)), /разрешения/);
  }
});

test('opening a local database with a missing key requires recovery and never substitutes another key', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const key = getOtpKey(config);
  const storage = openDatabase(config.dataDir, key);
  storage.db.close();
  const path = join(config.dataDir, 'otp.key');
  const backup = join(directory, 'saved.key');
  await rename(path, backup);
  assert.throws(() => getOtpKey(config), /Восстановите исходный/);
  await assert.rejects(readFile(path), { code: 'ENOENT' });
  await rename(backup, path);
  const reopened = openDatabase(config.dataDir, getOtpKey(config));
  reopened.db.close();
  if (process.platform === 'win32') {
    const original = await readFile(path);
    assert.equal(original.subarray(0, 14).toString(), 'forma-dpapi-v1');
    assert.equal(original.includes(key), false);
    await writeFile(path, key);
    assert.deepEqual(getOtpKey(config), key);
    assert.match((await readFile(path)).subarray(0, 15).toString(), /^forma-dpapi-v1\n$/);
    assert.deepEqual(getOtpKey(config), key);
  }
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

test('short and daily booking quotas persist and reject a new write atomically', async t => {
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
      for (let i = 160; i < 999; i++) {
        const id = i.toString(16).padStart(16, '0');
        insertBooking(first.db, first.contactsKey, { id, ...fixture, createdAt: now - 3600000 });
      }
    });
  } finally {
    first.db.close();
  }
  const second = openDatabase(config.dataDir, key);
  try {
    const request = { id: 'fe00000000000000', ...fixture };
    assert.equal(insertPublicBooking(second.db, second.contactsKey, request, now + 1000), 599);
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM bookings').get().total, 999);
    assert.equal(insertPublicBooking(second.db, second.contactsKey, request, now + 600001), 0);
    const later = { ...request, id: 'fe00000000000001' };
    assert.equal(insertPublicBooking(second.db, second.contactsKey, later, now + 600002), 82200);
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM bookings').get().total, 1000);
    assert.equal(insertPublicBooking(second.db, second.contactsKey, later, now + 23 * 3600000), 0);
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
    await provisionAdmin(db, rootKey, 'session-fixture', false);
    const username = adminLookup(rootKey, 'session-fixture');
    const hash = randomBytes(32).toString('hex');
    const ip = '192.0.2.1';
    const now = Date.now();
    saveSession(db, key, { hash, username, ip, expiresAt: now + 60000 });
    assert.deepEqual(activeSession(db, key, hash, ip, now), { hash, username, idleUntil: now + 60000 });
    assert.equal(activeSession(db, key, hash, '192.0.2.2', now), null);
    assert.equal(activeSession(db, key, hash, ip, now + 60000), null);
    db.prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?').run(now + 120000, hash);
    assert.equal(activeSession(db, key, hash, ip, now), null);
    assert.deepEqual(changeStatus(db, key, '0123456789abcdef', 'confirmed', 1, { hash, username }, ip), { error: 401 });
    const second = randomBytes(32).toString('hex');
    const minute = 60000;
    const expiresAt = now + 30 * minute;
    saveSession(db, key, { hash: second, username, ip, expiresAt }, now);
    assert.equal(activeSession(db, key, second, ip, now + 9 * minute).idleUntil, now + 10 * minute);
    assert.equal(activeSession(db, key, second, ip, now + 10 * minute, true), null);
    const third = randomBytes(32).toString('hex');
    saveSession(db, key, { hash: third, username, ip, expiresAt }, now);
    for (const elapsed of [9, 18, 27]) {
      const active = activeSession(db, key, third, ip, now + elapsed * minute, true);
      assert.equal(active.idleUntil, Math.min(expiresAt, now + (elapsed + 10) * minute));
    }
    assert.equal(activeSession(db, key, third, ip, expiresAt, true), null);
    db.prepare('UPDATE sessions SET idle_until = ? WHERE token_hash = ?').run(expiresAt, second);
    assert.equal(activeSession(db, key, second, ip, now), null);
  } finally {
    db.close();
  }
});

test('migration preserves bookings, history and login while removing plaintext contacts and administrator names', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const path = join(config.dataDir, 'studio.sqlite');
  const id = '1023456789abcdef';
  const contacts = { name: 'Пользователь проверки', email: 'legacy-check@example.com', comment: 'Замечание для проверки' };
  const username = 'audit-admin';
  const ref = adminLookup(key, username);
  const { db: legacy } = openDatabase(config.dataDir, key);
  let credentials;
  try {
    credentials = await provisionAdmin(legacy, key, username, false);
    const { password_salt, password_hash } = legacy.prepare('SELECT password_salt, password_hash FROM admins WHERE username = ?').get(ref);
    legacy.exec(`
      PRAGMA secure_delete = OFF;
      DELETE FROM key_verifier;
      DELETE FROM admins;
      ALTER TABLE admins DROP COLUMN identity_ciphertext;
      ALTER TABLE sessions DROP COLUMN idle_until;
      ALTER TABLE sessions DROP COLUMN integrity_tag;
      ALTER TABLE bookings DROP COLUMN contact_ciphertext;
      ALTER TABLE bookings ADD COLUMN name TEXT NOT NULL DEFAULT '';
      ALTER TABLE bookings ADD COLUMN email TEXT NOT NULL DEFAULT '';
      ALTER TABLE bookings ADD COLUMN comment TEXT NOT NULL DEFAULT '';
    `);
    legacy.prepare('INSERT INTO admins (username, password_salt, password_hash, otp_ciphertext) VALUES (?, ?, ?, ?)')
      .run(username, password_salt, password_hash, seal(credentials.otpSecret, username, key));
    legacy.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?)').run('legacy-session', username, '192.0.2.1', Date.now() + 60000);
    legacy.prepare(`INSERT INTO bookings (id, workshop, guests, status, version, created_at, name, email, comment)
      VALUES (?, 'wheel', 1, 'confirmed', 2, 1000, ?, ?, ?)`).run(id, contacts.name, contacts.email, contacts.comment);
    legacy.prepare(`INSERT INTO booking_history (booking_id, username, from_status, to_status, changed_at)
      VALUES (?, ?, 'new', 'confirmed', 1000)`).run(id, username);
  } finally {
    legacy.close();
  }
  assert.equal((await readFile(path)).includes(Buffer.from(contacts.email)), true);
  assert.throws(() => openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);

  const { db, contactsKey } = openDatabase(config.dataDir, key);
  try {
    const [booking] = listBookings(db, contactsKey, 'confirmed', 1).bookings;
    assert.deepEqual(booking, { id, workshop: 'Гончарный круг', guests: 1, status: 'confirmed', version: 2, createdAt: 1000, ...contacts });
    const audit = db.prepare('SELECT username, to_status FROM booking_history WHERE booking_id = ?').get(id);
    assert.equal(audit.to_status, 'confirmed');
    assert.equal(audit.username, ref);
    assert.equal(readAdminName(db, key, ref), username);
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
    assert.equal(db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'email'), false);
    assert.equal(db.prepare('SELECT count(*) AS total FROM sessions').get().total, 0);
    const code = new TOTP({ secret: Secret.fromBase32(credentials.otpSecret) }).generate();
    assert.ok(await login(db, key, sessionKey(key), '127.0.0.1', { username, password: credentials.password, code }));
  } finally {
    db.close();
  }
  assert.throws(() => openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);
  const bytes = await readFile(path);
  for (const value of [...Object.values(contacts), username]) assert.equal(bytes.includes(Buffer.from(value)), false);
});
