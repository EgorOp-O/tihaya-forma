import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { chmod, link, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { readSingleFile } from '../src/files.js';
import { currentSession } from '../src/auth.js';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { armor, Decrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { Secret, TOTP } from 'otpauth';
import { acceptablePassword, adminEnrollmentReady, confirmAdminAction, existingApproval, enrollmentApproval, changeAdminPassword, createStorageKey, getOtpKey, login, provisionAdmin, readAdminName, reserveLoginAttempt, rotateStorageKey } from '../src/auth.js';
import { archiveRecipient, writeArchive } from '../src/archives.js';
import { loadConfig, verifyVolumeId } from '../src/config.js';
import { upgradeLegacyContacts, openVisitorStore, activeSession, changeStatus, createBackup, insertBooking, insertPublicBooking, listBookings,
  openDatabase, privateDir, purgeBookings, releaseContact, rotateDatabaseKey, saveSession, transaction } from '../src/db.js';
import { ageArmorHeader, ageFingerprint, loadRecipient, readContact } from '../src/contacts.js';
import { checkContactKey, decryptContact, generateHybridRecipient, generateRecipient } from '../offline/contacts.js';
import { createBookingLimiter, createConcurrencyLimiter, createRateLimiter } from '../src/limits.js';
import { adminLookup, bookingKey, passwordContext, passwordKey, seal, sessionKey, unseal } from '../src/secrets.js';
import { appendHistory, verifyHistory } from '../src/history.js';

async function currentCode(secret) {
  const wait = 30000 - Date.now() % 30000;
  if (wait < 4000) await new Promise(resolve => setTimeout(resolve, wait + 100));
  return new TOTP({ secret: Secret.fromBase32(secret) }).generate();
}

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-security-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  return directory;
}

function localConfig(directory) {
  return loadConfig({ APP_MODE: 'local', APP_DATA_DIR: join(directory, 'storage') });
}

test('administrator setup refuses redirected output before creating credentials', async t => {
  const directory = await temporaryDirectory(t);
  const dataDir = join(directory, 'storage');
  const env = {
    ...process.env, APP_MODE: 'local', APP_ORIGIN: 'http://127.0.0.1:3000', APP_DATA_DIR: dataDir,
    ADMIN_IP: '', TRUST_PROXY: '', CONTACTS_PUBLIC_KEY_FILE: '', CONTACTS_PUBLIC_KEY_SHA256: '', CONTACTS_REQUIRE_PQ: '0',
  };
  await assert.rejects(promisify(execFile)(process.execPath, ['src/manage.js', 'admin:create', 'test-admin'], { env }), error => {
    assert.equal(error.stdout, '');
    assert.match(error.stderr, /интерактивный терминал/);
    return true;
  });
});

test('the HTTP database connection allows application queries and rejects maintenance operations', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const { db } = await openDatabase(config.dataDir, key, { server: true });
  try {
    assert.equal(db.prepare('SELECT count(*) AS total FROM workshops').get().total, 3);
    for (const sql of [
      "ATTACH DATABASE ':memory:' AS extra",
      'CREATE TABLE scratch (id INTEGER)',
      'PRAGMA foreign_keys = OFF',
      'SELECT name FROM sqlite_schema',
      'UPDATE bookings SET contact_ciphertext = ?',
      'DELETE FROM bookings',
    ]) {
      assert.throws(() => db.prepare(sql), /not authorized|prohibited/);
    }
  } finally {
    db.close();
  }
});

test('a verified backup restores encrypted bookings and history without carrying over active sessions', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const master = getOtpKey(config);
  const signingKey = sessionKey(master);
  const { db, vault } = await openDatabase(config.dataDir, master);
  const backups = join(directory, 'backups');
  const username = 'backup-fixture';
  const id = '1234567890abcdef';
  const email = 'backup-fixture@example.invalid';
  const login = { hash: 'fixture-session-hash', username: adminLookup(master, username),
    ip: '127.0.0.1', expiresAt: Date.now() + 1800000 };
  try {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0');
    await provisionAdmin(db, master, username, false);
    insertBooking(db, vault, { id, workshop: 'wheel', name: 'Пробная запись', email, guests: 1, comment: '' });
    saveSession(db, signingKey, login);
    assert.equal(changeStatus(db, vault, signingKey, id, 'confirmed', 1, login, login.ip).version, 2);

    await assert.rejects(createBackup(config.dataDir, master, join(config.dataDir, 'backups')), /за пределами/);
    await assert.rejects(createBackup(config.dataDir, randomBytes(32), backups), /не соответствует базе/);
    assert.deepEqual(await readdir(backups), []);
    const file = await createBackup(config.dataDir, master, backups);
    const bytes = await readFile(file);
    assert.equal(bytes.includes(Buffer.from(email)), false);
    assert.equal(bytes.includes(Buffer.from(username)), false);
    assert.ok(activeSession(db, signingKey, login.hash, login.ip));
    const restored = await openDatabase(dirname(file), master);
    try {
      const { bookings } = listBookings(restored.db, restored.vault, 'confirmed', 1);
      assert.equal(bookings.length, 1);
      assert.equal('email' in bookings[0], false);
      assert.equal(readContact(restored.vault, restored.db.prepare('SELECT * FROM bookings').get()).email, email);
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

test('exports and snapshots round-trip through age and the CLI refuses unprotected staging', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const master = getOtpKey(config);
  const { db, vault } = await openDatabase(config.dataDir, master);
  const id = '1234567890abcdef';
  const email = 'protected-export@example.invalid';
  try {
    insertBooking(db, vault, { id, workshop: 'wheel', guests: 1, name: 'Пробный', email, comment: '' });
  } finally { db.close(); }

  const identity = await generateHybridIdentity();
  const recipient = await identityToRecipient(identity);
  const publicFile = join(directory, 'archive.pub');
  await writeFile(publicFile, recipient + '\n');
  const fingerprint = ageFingerprint(recipient);
  const archiveDir = join(directory, 'archives');
  const exportPath = join(archiveDir, 'bookings.age');
  const backupPath = join(archiveDir, 'backup.age');
  const env = {
    ...process.env, APP_MODE: 'local', APP_ORIGIN: 'http://127.0.0.1:3000', APP_DATA_DIR: config.dataDir,
    ADMIN_IP: '', TRUST_PROXY: '', CONTACTS_PUBLIC_KEY_FILE: '', CONTACTS_PUBLIC_KEY_SHA256: '', CONTACTS_REQUIRE_PQ: '0',
  };
  const execute = promisify(execFile);
  const manage = (...args) => execute(process.execPath, ['src/manage.js', ...args], { env, windowsHide: true });
  await assert.rejects(manage('bookings:export', join(archiveDir, 'bookings.json'), publicFile, fingerprint));
  await assert.rejects(manage('bookings:export', exportPath, publicFile, '0'.repeat(64)), /отпечаток/);
  await manage('bookings:export', exportPath, publicFile, fingerprint);

  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  const encrypted = await readFile(exportPath);
  assert.match(encrypted.subarray(0, 100).toString(), /^age-encryption\.org\/v1\n-> mlkem768x25519 /);
  assert.equal(encrypted.includes(id), false);
  const contents = JSON.parse(new TextDecoder().decode(await decrypter.decrypt(encrypted)));
  assert.equal(contents.bookings[0].id, id);
  assert.ok(contents.bookings[0].contact_ciphertext);
  assert.equal(JSON.stringify(contents).includes(email), false);
  const wrongKey = new Decrypter();
  wrongKey.addIdentity(await generateHybridIdentity());
  await assert.rejects(wrongKey.decrypt(encrypted));
  await assert.rejects(decrypter.decrypt(encrypted.subarray(0, encrypted.length - 1)));
  await assert.rejects(manage('bookings:export', exportPath, publicFile, fingerprint), /EEXIST/);
  assert.deepEqual(await readFile(exportPath), encrypted);

  await assert.rejects(manage('backup:create', join(archiveDir, 'raw')));
  await assert.rejects(manage('backup:archive', backupPath, publicFile, fingerprint), /tmpfs/);
  assert.deepEqual(await readdir(archiveDir), ['bookings.age']);
  // Only synthetic fixtures are staged directly in the cross-platform test.
  const snapshot = await createBackup(config.dataDir, master, join(directory, 'fixture'));
  await writeArchive(backupPath, archiveRecipient(backupPath, publicFile, fingerprint), createReadStream(snapshot));
  assert.deepEqual((await readdir(archiveDir)).sort(), ['backup.age', 'bookings.age']);
  const restorePath = join(directory, 'restore');
  privateDir(restorePath);
  await writeFile(join(restorePath, 'studio.sqlite'), await decrypter.decrypt(await readFile(backupPath)), { mode: 0o600 });
  const restored = await openDatabase(restorePath, master);
  try {
    const row = restored.db.prepare('SELECT * FROM bookings WHERE id = ?').get(id);
    assert.equal(readContact(restored.vault, row).email, email);
  } finally { restored.db.close(); }
});

test('an offline recipient protects earlier and new contacts, including after backup and restore', async t => {
  const directory = await temporaryDirectory(t);
  const { dataDir } = localConfig(directory);
  const master = randomBytes(32);
  const pair = generateRecipient();
  const path = join(directory, 'pub.pem');
  const config = { production: true, contactsPublicFile: path, contactsFingerprint: pair.id };
  await writeFile(path, pair.privateKey, { mode: 0o600 });
  assert.throws(() => loadRecipient(config), /SPKI/);
  await writeFile(path, pair.publicKey);
  assert.throws(() => loadRecipient({ ...config, contactsFingerprint: '0'.repeat(64) }), /отпечаток/);
  const recipient = loadRecipient(config);
  const contacts = { name: 'Пробный посетитель', email: 'offline@example.invalid', comment: 'Утром' };
  const first = { id: '0000000000000001', workshop: 'wheel', guests: 1, ...contacts };
  const second = { ...first, id: '0000000000000002' };
  const initial = await openDatabase(dataDir, master);
  try {
    insertBooking(initial.db, initial.vault, first);
  } finally { initial.db.close(); }
  const protectedDb = await openDatabase(dataDir, master, { recipient });
  const backups = join(directory, 'backups');
  let file;
  try {
    const { db, vault } = protectedDb;
    assert.throws(() => insertBooking(db, vault, second), /контактов/);
    assert.deepEqual(await insertPublicBooking(db, vault, second), { id: second.id });
    const list = listBookings(db, vault, '', 1);
    assert.equal(list.contactMode, 'offline');
    assert.equal(list.total, 2);
    assert.equal(JSON.stringify(list).includes(contacts.email), false);
    for (const row of db.prepare('SELECT * FROM bookings').all()) {
      const { envelope } = readContact(vault, row);
      assert.equal(envelope.split('.').length, 5);
      assert.equal(envelope.includes(contacts.email), false);
      assert.deepEqual(await decryptContact(envelope, row.id, pair.privateKey, pair.passphrase), contacts);
      await assert.rejects(decryptContact(envelope, '0000000000000003', pair.privateKey, pair.passphrase));
      await assert.rejects(decryptContact(envelope, row.id, pair.privateKey, randomBytes(32).toString('base64url')));
    }
    await assert.rejects(createBackup(dataDir, master, backups), /режим защиты/);
    file = await createBackup(dataDir, master, backups, recipient);
  } finally { protectedDb.db.close(); }
  await assert.rejects(openDatabase(dataDir, master), /открытый ключ/);
  const restored = await openDatabase(dirname(file), master, { recipient });
  try {
    const row = restored.db.prepare('SELECT * FROM bookings WHERE id = ?').get(first.id);
    const { envelope } = readContact(restored.vault, row);
    assert.deepEqual(await decryptContact(envelope, first.id, pair.privateKey, pair.passphrase), contacts);
  } finally { restored.db.close(); }
});

test('switching RSA contacts to hybrid age preserves both generations through master rotation and restore', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const old = getOtpKey(config);
  const pairs = [generateRecipient(), await generateHybridRecipient()];
  const recipients = [];
  for (const [i, pair] of pairs.entries()) {
    const path = join(directory, 'recipient-' + i);
    await writeFile(path, pair.publicKey);
    const keyConfig = { contactsPublicFile: path, contactsFingerprint: pair.id };
    if (i === 0) assert.throws(() => loadRecipient({ ...keyConfig, contactsRequirePq: true }), /гибридный/);
    if (i === 1) {
      const invalid = pair.publicKey.slice(0, -1) + (pair.publicKey.endsWith('q') ? 'p' : 'q');
      await writeFile(path, invalid);
      assert.throws(() => loadRecipient({ ...keyConfig, contactsFingerprint: ageFingerprint(invalid) }), /Некорректный/);
      await writeFile(path, pair.publicKey + '\n');
      assert.throws(() => loadRecipient({ ...keyConfig, contactsFingerprint: '0'.repeat(64) }), /отпечаток/);
    }
    recipients.push(loadRecipient({ ...keyConfig, contactsRequirePq: i === 1 }));
  }
  const ids = ['0000000000000021', '0000000000000022'];
  const fixture = { workshop: 'wheel', guests: 1, name: 'Пробный', email: 'rotation@example.invalid', comment: '' };
  const first = await openDatabase(config.dataDir, old, { recipient: recipients[0] });
  let credentials;
  const username = 'rotate-demo';
  const ref = adminLookup(old, username);
  const session = { username: ref, hash: randomBytes(32).toString('hex'), ip: '192.0.2.1', expiresAt: Date.now() + 1800000 };
  try {
    credentials = await provisionAdmin(first.db, old, username, false, first.vault.trafficKey);
    assert.deepEqual(await insertPublicBooking(first.db, first.vault, { ...fixture, id: ids[0] }), { id: ids[0] });
    saveSession(first.db, sessionKey(old), session);
    assert.equal(changeStatus(first.db, first.vault, sessionKey(old), ids[0], 'confirmed', 1, session, session.ip).version, 2);
  } finally { first.db.close(); }
  const second = await openDatabase(config.dataDir, old, { recipient: recipients[1] });
  try {
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, { ...fixture, id: ids[1] }), { id: ids[1] });
    second.db.exec('BEGIN');
    try {
      second.db.exec('DELETE FROM booking_history');
      assert.throws(() => verifyHistory(second.db, second.vault.key), /целостность/);
    } finally { second.db.exec('ROLLBACK'); }
    second.db.exec('BEGIN');
    try {
      second.db.exec("UPDATE booking_history SET to_status = 'declined'");
      assert.throws(() => verifyHistory(second.db, second.vault.key), /целостность/);
    } finally { second.db.exec('ROLLBACK'); }
  } finally { second.db.close(); }
  await rotateStorageKey(config, recipients[1]);
  const next = getOtpKey(config);
  assert.notDeepEqual(next, old);
  await rotateDatabaseKey(config.dataDir, old, next, recipients[1]);
  await assert.rejects(openDatabase(config.dataDir, old, { recipient: recipients[1] }), /Ключ шифрования/);
  const file = await createBackup(config.dataDir, next, join(directory, 'backups'), recipients[1]);
  const restored = await openDatabase(dirname(file), next, { recipient: recipients[1], server: true });
  try {
    const { db, vault } = restored;
    assert.equal(db.prepare('SELECT count(*) AS total FROM sessions').get().total, 0);
    for (const [i, id] of ids.entries()) {
      const { envelope } = readContact(vault, db.prepare('SELECT * FROM bookings WHERE id = ?').get(id));
      assert.equal(envelope.startsWith(ageArmorHeader), i === 1);
      assert.equal(envelope.includes(fixture.email), false);
      assert.equal((await decryptContact(envelope, id, pairs[i].privateKey, pairs[i].passphrase)).email, fixture.email);
      const wrong = pairs[1 - i];
      await assert.rejects(decryptContact(envelope, id, wrong.privateKey, wrong.passphrase));
      if (i === 1) {
        await assert.rejects(decryptContact(envelope, ids[0], pairs[i].privateKey, pairs[i].passphrase), /не соответствует/);
        const altered = armor.decode(envelope);
        altered[altered.length - 1] ^= 1;
        await assert.rejects(decryptContact(armor.encode(altered), id, pairs[i].privateKey, pairs[i].passphrase));
      }
    }
    verifyHistory(db, vault.key);
    const recovery = { username, password: credentials.password, code: credentials.recoveryCodes[0] };
    assert.ok(await login(db, next, sessionKey(next), session.ip, recovery, vault.trafficKey));
    assert.equal(await login(db, next, sessionKey(next), session.ip, recovery, vault.trafficKey), null);
    const identity = { username: adminLookup(next, username), hash: session.hash, ip: session.ip, expiresAt: Date.now() + 1800000 };
    saveSession(db, sessionKey(next), identity);
    const code = await currentCode(credentials.otpSecret);
    assert.ok(await changeAdminPassword(db, next, sessionKey(next), identity, session.ip,
      { password: credentials.password, newPassword: 'a newly minted test password', code }));
    assert.equal(activeSession(db, sessionKey(next), identity.hash, identity.ip), null);
    assert.ok(await login(db, next, sessionKey(next), session.ip,
      { username, password: 'a newly minted test password', code: credentials.recoveryCodes[1] }, vault.trafficKey));
  } finally { restored.db.close(); }
});

test('contact release budgets survive restart and booking integrity is checked before use', async t => {
  const { dataDir } = localConfig(await temporaryDirectory(t));
  const master = randomBytes(32);
  const signingKey = sessionKey(master);
  const fixture = { id: '0000000000000010', workshop: 'wheel', guests: 1, name: 'Тест', email: 'view@example.invalid', comment: '' };
  const now = Date.now();
  const session = { username: adminLookup(master, 'view-fixture'), hash: randomBytes(32).toString('hex'),
    ip: '192.0.2.1', expiresAt: now + 1800000 };
  const first = await openDatabase(dataDir, master);
  try {
    const { db, vault } = first;
    await provisionAdmin(db, master, 'view-fixture', false);
    const admin = db.prepare('SELECT * FROM admins').get();
    assert.equal('password_hash' in admin, false);
    const verifier = unseal(admin.password_ciphertext, passwordContext(session.username, admin.password_salt, admin.otp_ciphertext),
      passwordKey(master));
    assert.match(verifier, /^[0-9a-f]{64}$/);
    saveSession(db, signingKey, session, now);
    assert.notEqual(db.prepare('SELECT ip FROM sessions').get().ip, session.ip);
    insertBooking(db, vault, fixture);
    const row = db.prepare('SELECT * FROM bookings').get();
    for (const change of [{ status: 'confirmed' }, { guests: 2 }, { version: 3 }, { workshop: 'glazing' }, { created_at: 20 }]) {
      assert.throws(() => readContact(vault, { ...row, ...change }), /целостность/);
    }
    for (let i = 0; i < 10; i++) {
      assert.equal(releaseContact(db, vault, signingKey, fixture.id, 1, session, session.ip, now).contact.email, fixture.email);
    }
  } finally { first.db.close(); }
  const { db, vault } = await openDatabase(dataDir, master);
  try {
    const release = elapsed => releaseContact(db, vault, signingKey, fixture.id, 1, session, session.ip, now + elapsed);
    assert.equal(release(1000).retryAfter, 59);
    for (let minute = 1; minute < 10; minute++) {
      for (let i = 0; i < 10; i++) assert.ok(release(minute * 60000).contact);
    }
    assert.equal(release(550000).retryAfter, 3050);
    assert.equal(release(600000).error, 401);
    assert.equal(db.prepare('SELECT count(*) AS total FROM contact_reads').get().total, 100);
  } finally { db.close(); }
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
  const acquire = createConcurrencyLimiter(2);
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

test('bounded file reads require one regular file under its canonical directory', async t => {
  const directory = await temporaryDirectory(t);
  const path = join(directory, 'resource');
  await writeFile(path, 'fixture');
  assert.equal(readSingleFile(path, 7).body.toString(), 'fixture');
  assert.throws(() => readSingleFile(path, 6));
  assert.throws(() => readSingleFile(directory, 512));
  const alias = join(await temporaryDirectory(t), 'alias');
  await symlink(directory, alias, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => readSingleFile(join(alias, 'resource'), 512));
  await link(path, join(directory, 'second-name'));
  assert.throws(() => readSingleFile(path, 512));
});

test('production encryption key can be mounted separately and must be private', async t => {
  const directory = await temporaryDirectory(t);
  const secrets = join(directory, 'secrets');
  privateDir(secrets);
  const path = join(secrets, 'storage.key');
  const env = {
    APP_MODE: 'production', APP_ORIGIN: 'https://studio.example.com', ADMIN_IP: '192.0.2.1',
    APP_DATA_DIR: join(directory, 'data'), TLS_CERT_FILE: join(directory, 'cert'), TLS_KEY_FILE: join(directory, 'key'),
    ADMIN_TLS_CA_FILE: join(directory, 'ca.pem'), ADMIN_TLS_CERT_SHA256: 'a'.repeat(64),
    CONTACTS_PUBLIC_KEY_FILE: join(directory, 'pub.pem'), CONTACTS_PUBLIC_KEY_SHA256: 'b'.repeat(64),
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
  const storage = await openDatabase(config.dataDir, key);
  storage.db.close();
  const path = join(config.dataDir, 'otp.key');
  const backup = join(directory, 'saved.key');
  await rename(path, backup);
  assert.throws(() => getOtpKey(config), /Восстановите исходный/);
  await assert.rejects(readFile(path), { code: 'ENOENT' });
  await rename(backup, path);
  const reopened = await openDatabase(config.dataDir, getOtpKey(config));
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
  const first = await openDatabase(config.dataDir, key);
  const start = Date.now();
  try {
    for (let attempt = 0; attempt < 4; attempt++) assert.equal(reserveLoginAttempt(first.db, 'source-a', 'user-a', start), 0);
  } finally {
    first.db.close();
  }
  const second = await openDatabase(config.dataDir, key);
  try {
    assert.equal(reserveLoginAttempt(second.db, 'source-b', 'user-a', start), 1);
    assert.equal(reserveLoginAttempt(second.db, 'source-b', 'user-b', start), 0);
    assert.equal(reserveLoginAttempt(second.db, 'source-a', 'user-a', start + 1000), 0);
  } finally {
    second.db.close();
  }
});

test('visitor operations reuse startup statements and assign their own initial state', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const { db, vault } = await openDatabase(config.dataDir, getOtpKey(config));
  const store = openVisitorStore(config.dataDir, vault);
  const contact = { name: "О'Брайен", email: "o'brien@example.invalid", comment: '«Глина & глазурь»\n15:00' };
  const first = { id: '0000000000000001', workshop: 'wheel', guests: 2, ...contact };
  const second = { ...first, id: '0000000000000002' };
  const select = db.prepare('SELECT * FROM bookings ORDER BY id');
  const prepare = t.mock.method(DatabaseSync.prototype, 'prepare');
  const exec = t.mock.method(DatabaseSync.prototype, 'exec');
  try {
    assert.ok(store.hasWorkshop('wheel'));
    assert.ok(store.workshops().some(row => row.slug === 'wheel'));
    const now = Date.now();
    assert.deepEqual(await store.book({ ...first, status: 'confirmed', createdAt: 1, version: 7 }, 'a', 'one'), { id: first.id });
    assert.deepEqual(await store.book(second, 'a', 'one'), { id: first.id });
    await assert.rejects(store.book(first, 'a', 'two'), /identifier already exists/);
    assert.deepEqual(await store.book(second, 'a', 'two'), { id: second.id });
    assert.equal(prepare.mock.callCount(), 0);
    assert.equal(exec.mock.callCount(), 0);
    const records = select.all();
    assert.equal(records.length, 2);
    for (const row of records) {
      assert.equal(row.status, 'new');
      assert.equal(row.version, 1);
      assert.ok(row.created_at >= now);
      assert.deepEqual(readContact(vault, row), contact);
    }
  } finally {
    prepare.mock.restore();
    exec.mock.restore();
    store.close();
    db.close();
  }
});

test('short and daily booking quotas persist and reject a new write atomically', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const key = getOtpKey(config);
  const now = Date.now();
  const fixture = { workshop: 'wheel', name: 'Проверка', email: 'limit@example.com', guests: 1, comment: '', createdAt: now };
  const first = await openDatabase(config.dataDir, key);
  try {
    transaction(first.db, () => {
      for (let i = 0; i < 160; i++) {
        const id = i.toString(16).padStart(16, '0');
        insertBooking(first.db, first.vault, { id, ...fixture });
      }
      for (let i = 160; i < 999; i++) {
        const id = i.toString(16).padStart(16, '0');
        insertBooking(first.db, first.vault, { id, ...fixture, createdAt: now - 3600000 });
      }
    });
  } finally {
    first.db.close();
  }
  const second = await openDatabase(config.dataDir, key);
  try {
    const request = { id: 'fe00000000000000', ...fixture };
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, request, now + 1000), { retryAfter: 599 });
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM bookings').get().total, 999);
    const retryRef = 'same-form-and-fields';
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, request, now + 600001, 'source', retryRef),
      { id: request.id });
    const later = { ...request, id: 'fe00000000000001' };
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, later, now + 600002, 'source', retryRef),
      { id: request.id });
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM booking_sources').get().total, 1);
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, later, now + 600002), { retryAfter: 82200 });
    assert.equal(second.db.prepare('SELECT count(*) AS total FROM bookings').get().total, 1000);
    assert.deepEqual(await insertPublicBooking(second.db, second.vault, later, now + 23 * 3600000), { id: later.id });
  } finally {
    second.db.close();
  }
});

test('administrative session is signed, bound to its IP and expires on schedule', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const rootKey = getOtpKey(config);
  const key = sessionKey(rootKey);
  const { db, vault } = await openDatabase(config.dataDir, rootKey);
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
    const missingBooking = randomBytes(8).toString('hex');
    assert.deepEqual(changeStatus(db, vault, key, missingBooking, 'confirmed', 1, { hash, username }, ip), { error: 401 });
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
  const { db: legacy } = await openDatabase(config.dataDir, key);
  let credentials;
  try {
    credentials = await provisionAdmin(legacy, key, username, false);
    const { password_salt, password_ciphertext, otp_ciphertext } = legacy.prepare('SELECT * FROM admins WHERE username = ?').get(ref);
    const password_hash = unseal(password_ciphertext, passwordContext(ref, password_salt, otp_ciphertext), passwordKey(key));
    legacy.exec(`
      PRAGMA secure_delete = OFF;
      DELETE FROM key_verifier;
      DELETE FROM admins;
      ALTER TABLE admins RENAME COLUMN password_ciphertext TO password_hash;
      ALTER TABLE admins DROP COLUMN identity_ciphertext;
      ALTER TABLE sessions DROP COLUMN idle_until;
      ALTER TABLE sessions DROP COLUMN integrity_tag;
      ALTER TABLE bookings DROP COLUMN contact_ciphertext;
      ALTER TABLE bookings DROP COLUMN integrity_tag;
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
  await assert.rejects(openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);

  const { db, vault } = await openDatabase(config.dataDir, key);
  try {
    const [booking] = listBookings(db, vault, 'confirmed', 1).bookings;
    assert.deepEqual(booking, { id, workshop: 'Гончарный круг', guests: 1, status: 'confirmed', version: 2, createdAt: 1000 });
    assert.deepEqual(readContact(vault, db.prepare('SELECT * FROM bookings').get()), contacts);
    const audit = db.prepare('SELECT username, to_status FROM booking_history WHERE booking_id = ?').get(id);
    assert.equal(audit.to_status, 'confirmed');
    assert.equal(audit.username, ref);
    assert.equal(readAdminName(db, key, ref), username);
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
    assert.equal(db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'email'), false);
    assert.equal(db.prepare('SELECT count(*) AS total FROM sessions').get().total, 0);
    const code = await currentCode(credentials.otpSecret);
    assert.ok(await login(db, key, sessionKey(key), '127.0.0.1', { username, password: credentials.password, code }));
  } finally {
    db.close();
  }
  await assert.rejects(openDatabase(config.dataDir, randomBytes(32)), /Ключ шифрования не соответствует базе/);
  const bytes = await readFile(path);
  for (const value of [...Object.values(contacts), username]) assert.equal(bytes.includes(Buffer.from(value)), false);
});

test('legacy contacts gain a hybrid layer once and survive archive restoration', async t => {
  const directory = await temporaryDirectory(t);
  const config = localConfig(directory);
  const master = getOtpKey(config);
  const previous = generateRecipient();
  const next = await generateHybridRecipient();
  async function recipient(pair) {
    const path = join(directory, pair.id);
    await writeFile(path, pair.publicKey);
    return loadRecipient({ contactsPublicFile: path, contactsFingerprint: pair.id });
  }
  const initial = await openDatabase(config.dataDir, master, { recipient: await recipient(previous) });
  const contact = { name: "О'Брайен", email: 'example@example.invalid', comment: 'Керамика' };
  const id = 'a000000000000001';
  try {
    const store = openVisitorStore(config.dataDir, initial.vault);
    try {
      assert.deepEqual(Object.keys(store).sort(), ['book', 'close', 'hasWorkshop', 'workshops']);
      assert.ok(store.hasWorkshop('wheel'));
      assert.deepEqual(await store.book({ id, workshop: 'wheel', guests: 1, ...contact }, 'visitor', 'retry'), { id });
    } finally { store.close(); }
  } finally { initial.db.close(); }
  const hybrid = await recipient(next);
  const migrated = await openDatabase(config.dataDir, master, { recipient: hybrid });
  try {
    assert.equal(await upgradeLegacyContacts(migrated.db, migrated.vault), 1);
    assert.equal(await upgradeLegacyContacts(migrated.db, migrated.vault), 0);
  } finally { migrated.db.close(); }
  const snapshot = await createBackup(config.dataDir, master, join(directory, 'copies'), hybrid);
  const restored = await openDatabase(dirname(snapshot), master, { recipient: hybrid });
  try {
    const row = restored.db.prepare('SELECT * FROM bookings WHERE id = ?').get(id);
    assert.equal(row.recipient_id, next.id);
    const { envelope } = readContact(restored.vault, row);
    assert.ok(envelope.startsWith(ageArmorHeader));
    assert.deepEqual(await decryptContact(envelope, id, next.privateKey, next.passphrase, async () => previous), contact);
  } finally { restored.db.close(); }
});

test('encrypted storage requires the configured LUKS2 volume and an existing database', async t => {
  const directory = await temporaryDirectory(t);
  const uuid = '11111111-2222-3333-4444-555555555555';
  const suffix = uuid.replaceAll('-', '') + '-storage';
  verifyVolumeId(uuid, 'CRYPT-LUKS2-' + suffix);
  assert.throws(() => verifyVolumeId(uuid, 'CRYPT-LUKS1-' + suffix), /LUKS2/);
  assert.throws(() => verifyVolumeId(uuid, 'CRYPT-LUKS2-0' + suffix), /LUKS2/);
  assert.throws(() => loadConfig({ APP_DATA_DIR: directory, APP_LUKS_UUID: uuid }), /LUKS2/);
  assert.deepEqual(await readdir(directory), []);
});

test('a configured private slot selects only a previously initialized store', async t => {
  const root = await temporaryDirectory(t);
  const slot = randomBytes(32).toString('hex');
  const env = { APP_DATA_DIR: root, APP_STORAGE_SLOT: slot };
  assert.throws(() => loadConfig(env), /хранилище/);
  assert.deepEqual(await readdir(root), []);
  const path = join(root, slot.slice(0, 32), slot.slice(32));
  const storage = await openDatabase(path, randomBytes(32));
  storage.db.close();
  assert.equal(loadConfig(env).dataDir, path);
});

test('a live production session requires the approved enrollment on each read', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const master = randomBytes(32);
  const { db, vault } = await openDatabase(config.dataDir, master);
  try {
    const username = 'test-owner';
    const credentials = await provisionAdmin(db, master, username, false, vault.trafficKey);
    const certificate = 'AB'.repeat(32);
    const adminApproval = { certificate, pin: existingApproval(db, master, username, certificate) };
    const signingKey = randomBytes(32);
    const ip = '127.0.0.1';
    const token = await login(db, master, signingKey, ip,
      { username, password: credentials.password, code: credentials.recoveryCodes[0] }, vault.trafficKey, adminApproval);
    assert.ok(token);
    const read = approval => currentSession(db, signingKey,
      { production: true, adminApproval: approval, cookieName: '__Host-forma_session' },
      { headers: { cookie: '__Host-forma_session=' + token } }, ip, master);
    assert.ok(read(adminApproval));
    assert.equal(read({ ...adminApproval, pin: null }), null);
    assert.equal(read(adminApproval), null);
  } finally { db.close(); }
});

test('operator approval follows certificate and enrollment, confirmations commit with the operation', async t => {
  const config = localConfig(await temporaryDirectory(t));
  const master = randomBytes(32);
  const { db, vault } = await openDatabase(config.dataDir, master);
  try {
    const username = 'operator-test';
    const certificate = 'AB'.repeat(32);
    const credentials = await provisionAdmin(db, master, username, false, vault.trafficKey);
    const pin = existingApproval(db, master, username, certificate);
    assert.equal(adminEnrollmentReady(db, master, { certificate, pin }), true);
    assert.equal(adminEnrollmentReady(db, master, { certificate, pin: null }), false);
    assert.equal(adminEnrollmentReady(db, master, { certificate: 'CD'.repeat(32), pin }), false);
    assert.equal(pin, enrollmentApproval(username, credentials.otpSecret, certificate));
    assert.notEqual(pin, existingApproval(db, master, username, 'CD'.repeat(32)));
    const ref = adminLookup(master, username);
    const session = { username: ref, hash: randomBytes(32).toString('hex'), ip: '192.0.2.1', expiresAt: Date.now() + 1800000 };
    saveSession(db, sessionKey(master), session);
    const now = Date.now();
    const code = new TOTP({ secret: Secret.fromBase32(credentials.otpSecret) }).generate({ timestamp: now });
    for (const offset of [-30000, 30000]) {
      const adjacent = new TOTP({ secret: Secret.fromBase32(credentials.otpSecret) }).generate({ timestamp: now + offset });
      if (adjacent !== code) assert.deepEqual(transaction(db, () =>
        confirmAdminAction(db, master, session, adjacent, now)), { error: 403 });
    }
    const check = () => confirmAdminAction(db, master, session, code, now);
    const changed = { certificate: 'CD'.repeat(32), pin };
    assert.deepEqual(transaction(db, () => confirmAdminAction(db, master, session, code, now, changed)), { error: 401 });
    const approved = { certificate, pin };
    assert.throws(() => transaction(db, () => {
      assert.equal(confirmAdminAction(db, master, session, code, now, approved), null);
      throw new Error('transaction cancelled');
    }), /cancelled/);
    assert.equal(transaction(db, check), null);
    assert.deepEqual(transaction(db, check), { error: 403 });
    db.prepare("UPDATE login_budgets SET attempts = 4 WHERE scope = 'confirmation' AND subject = ?").run(ref);
    assert.deepEqual(transaction(db, check), { error: 401 });
    assert.equal(activeSession(db, sessionKey(master), session.hash, session.ip), null);
    assert.equal(transaction(db, check).error, 429);
    await provisionAdmin(db, master, username, true, vault.trafficKey);
    assert.notEqual(existingApproval(db, master, username, certificate), pin);
    assert.equal(adminEnrollmentReady(db, master, { certificate, pin }), false);
    const updated = existingApproval(db, master, username, certificate);
    assert.equal(adminEnrollmentReady(db, master, { certificate, pin: updated }), true);
  } finally { db.close(); }
});

test('offline key check exercises hybrid and legacy recipients without any booking', async t => {
  const directory = await temporaryDirectory(t);
  for (const pair of [await generateHybridRecipient(), generateRecipient()]) {
    const path = join(directory, 'recipient.pub');
    await writeFile(path, pair.publicKey);
    const recipient = loadRecipient({ contactsPublicFile: path, contactsFingerprint: pair.id });
    await checkContactKey(recipient, pair.privateKey, pair.passphrase);
    await assert.rejects(checkContactKey(recipient, pair.privateKey, randomBytes(32).toString('base64url')), /Проверка не пройдена/);
  }
});

test('repeated history checks validate changed blocks, the tail and the anchor across retention', async t => {
  const { dataDir } = localConfig(await temporaryDirectory(t));
  const master = randomBytes(32);
  const { db, vault } = await openDatabase(dataDir, master);
  try {
    await provisionAdmin(db, master, 'history-test', false, vault.trafficKey);
    const username = adminLookup(master, 'history-test');
    const before = Date.now() - 90 * 86400000;
    const ids = [-1, 0, 1].map(() => randomBytes(8).toString('hex'));
    transaction(db, () => {
      ids.forEach((id, i) => insertBooking(db, vault, {
        id, workshop: 'wheel', guests: 1, name: 'Test', email: 'test@example.invalid',
        comment: '', createdAt: before + i - 1,
      }));
      for (let i = 0; i < 520; i++) {
        appendHistory(db, vault.key, { bookingId: ids[i % 3], username, from: 'new', to: 'confirmed', at: before + i });
      }
    });
    const verify = () => verifyHistory(db, vault.key);
    verify();
    verify();
    for (const id of [1, 256, 257, 512, 520]) {
      db.exec('BEGIN');
      db.prepare('UPDATE booking_history SET changed_at = changed_at + 1 WHERE id = ?').run(id);
      assert.throws(verify, /целостность/);
      db.exec('ROLLBACK');
      verify();
    }
    db.exec("BEGIN; DELETE FROM protected_state WHERE name = 'history'");
    assert.throws(verify, /контрольная запись/);
    db.exec('ROLLBACK');
    assert.equal(purgeBookings(db, vault, before), 1);
    assert.deepEqual(db.prepare('SELECT id FROM bookings ORDER BY created_at').all().map(row => row.id), ids.slice(1));
    assert.equal(db.prepare('SELECT count(*) AS n FROM booking_history').get().n, 346);
    verify();
    verify();
  } finally { db.close(); }
});

test('password policy counts Unicode characters and checks context on a comparison copy', () => {
  const allowed = value => acceptablePassword(value, 'test-user');
  assert.equal(allowed('🏺'.repeat(8)), false);
  assert.equal(allowed('Образец длинной фразы из нескольких слов'), true);
  assert.equal(allowed('Проект ТиХаЯ фОрМа 2026'), false);
  assert.equal(allowed('Test_user example for the account'), false);
  assert.equal(allowed('abc'.repeat(43)), false);
});
