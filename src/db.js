import { randomUUID } from 'node:crypto';
import { lstatSync, mkdirSync, openSync, closeSync, renameSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';
import { assertPrivateLocation, resolveStoragePath } from './config.js';
import { adminIdentityKey, adminLookup, bookingKey, passwordContext, passwordKey, peerRef, seal, sessionTag, unseal, validSessionTag } from './secrets.js';
import { bookingTag, contactVault, encryptForRecipient, readContact, storeContact, verifyBooking } from './contacts.js';

const workshops = [
  ['wheel', 'Гончарный круг', 'Почувствуйте ритм круга и сделайте свою первую чашу или пиалу.', 120, 75],
  ['handbuilding', 'Ручная лепка', 'Слепите чашку, вазу или тарелку и добавьте фактуру, которую придумали сами.', 120, 65],
  ['glazing', 'Роспись керамики', 'Выберите готовую форму и распишите её кистью и цветными глазурями.', 90, 55],
];

export const statuses = ['new', 'confirmed', 'declined'];
export const pageSize = 20;
const idleTimeout = 10 * 60 * 1000;

const windowsAcl = String.raw`
$ErrorActionPreference = 'Stop'
$path = $env:FORMA_ACL_PATH
$sidType = [System.Security.Principal.SecurityIdentifier]
$current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allowed = @($current, 'S-1-5-18', 'S-1-5-32-544')
$acl = Get-Acl -LiteralPath $path
if ($env:FORMA_ACL_CREATE -eq '1') {
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in $acl.GetAccessRules($true, $false, $sidType)) { $acl.RemoveAccessRuleSpecific($rule) }
  foreach ($value in @($current, 'S-1-5-18') | Select-Object -Unique) {
    $sid = [System.Security.Principal.SecurityIdentifier]::new($value)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $path -AclObject $acl
}
if ($acl.GetOwner($sidType).Value -notin $allowed) { exit 1 }
if ($env:FORMA_ACL_DIRECTORY -eq '1' -and !$acl.AreAccessRulesProtected) { exit 1 }
foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
  if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { exit 1 }
}
`;

function checkWindowsAcl(path, isDirectory, created = false) {
  if (process.platform !== 'win32') return;
  const shell = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  // Preserve the host's PowerShell settings, but keep application configuration out of the child process.
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (/^(?:OTP_|APP_|TLS_|ADMIN_|FORMA_|PSModulePath$)/i.test(name)) delete env[name];
  }
  const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(windowsAcl, 'utf16le').toString('base64')],
    { windowsHide: true, timeout: 10000, env: { ...env, PSModulePath: join(dirname(shell), 'Modules'), FORMA_ACL_PATH: path,
      FORMA_ACL_DIRECTORY: isDirectory ? '1' : '0', FORMA_ACL_CREATE: created ? '1' : '0' } });
  if (result.error?.code === 'ETIMEDOUT') throw new Error('Время проверки прав Windows ACL истекло.');
  if (result.status !== 0) throw new Error('Проверьте Windows ACL: APP_DATA_DIR должен быть приватным каталогом текущей учётной записи.');
}

export function privateDir(path) {
  assertPrivateLocation(path);
  if (process.platform !== 'win32') process.umask(0o077);
  const created = Boolean(mkdirSync(path, { recursive: true, mode: 0o700 }));
  const info = lstatSync(path);
  if (!info.isDirectory() || (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o077)))) {
    throw new Error('Для данных нужен отдельный приватный каталог текущего пользователя.');
  }
  checkWindowsAcl(path, true, created);
}

export function privateFile(path) {
  const info = lstatSync(path);
  if (!info.isFile() || info.nlink !== 1 || (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o077)))) {
    throw new Error('Проверьте владельца и разрешения приватного файла.');
  }
  checkWindowsAcl(path, false);
}

function checkDatabaseFiles(path) {
  privateFile(path);
  for (const suffix of ['-journal', '-wal', '-shm']) {
    try { privateFile(path + suffix); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

export async function openDatabase(dataDir, masterKey, { server = false, recipient = null } = {}) {
  const vault = contactVault(masterKey, recipient);
  privateDir(dataDir);
  const path = join(dataDir, 'studio.sqlite');
  try { closeSync(openSync(path, 'wx', 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  checkDatabaseFiles(path);
  const db = new DatabaseSync(path, { timeout: 5000, defensive: true, allowExtension: false });
  try {
    db.exec(`
      PRAGMA trusted_schema = OFF;
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
    `);
    // This connection is not exposed until the entire migration has committed.
    db.exec('BEGIN IMMEDIATE');
    const initialized = db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'integrity_tag');
    db.exec(`
      CREATE TABLE IF NOT EXISTS workshops (
        slug TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
        duration INTEGER NOT NULL, price INTEGER NOT NULL, position INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS bookings (
        id TEXT PRIMARY KEY, workshop TEXT NOT NULL REFERENCES workshops(slug),
        guests INTEGER NOT NULL CHECK(guests BETWEEN 1 AND 4), contact_ciphertext TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','confirmed','declined')),
        version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, integrity_tag BLOB NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS bookings_created ON bookings(created_at DESC, id DESC);
      CREATE INDEX IF NOT EXISTS bookings_status ON bookings(status, created_at DESC, id DESC);
      CREATE TABLE IF NOT EXISTS admins (
        username TEXT PRIMARY KEY, password_salt TEXT NOT NULL, password_ciphertext TEXT NOT NULL,
        otp_ciphertext TEXT NOT NULL, last_step INTEGER NOT NULL DEFAULT -1,
        identity_ciphertext TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES admins(username),
        ip TEXT NOT NULL, expires_at INTEGER NOT NULL, integrity_tag BLOB NOT NULL,
        idle_until INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS sessions_user ON sessions(username);
      CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY CHECK(id = 1), window_end INTEGER NOT NULL, attempts INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS contact_reads (
        id INTEGER PRIMARY KEY, accessed_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS key_verifier (
        id INTEGER PRIMARY KEY CHECK(id = 1), ciphertext TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS booking_history (
        id INTEGER PRIMARY KEY, booking_id TEXT NOT NULL REFERENCES bookings(id),
        username TEXT NOT NULL REFERENCES admins(username), from_status TEXT NOT NULL,
        to_status TEXT NOT NULL, changed_at INTEGER NOT NULL
      ) STRICT;
    `);
    const previous = verifyStorageKey(db, masterKey, vault.key, { initialize: !initialized });
    if (initialized && previous === 'ready') throw new Error('Версия защиты базы не соответствует схеме.');
    migrateContacts(db, vault.key);
    await migrateProtection(db, vault, previous);
    migrateAdminIdentities(db, masterKey);
    migratePasswords(db, masterKey);
    const sessionColumns = db.prepare('PRAGMA table_info(sessions)').all().map(column => column.name);
    if (!sessionColumns.includes('integrity_tag')) {
      db.exec("DELETE FROM sessions; ALTER TABLE sessions ADD COLUMN integrity_tag BLOB NOT NULL DEFAULT X''");
    }
    if (!sessionColumns.includes('idle_until')) {
      db.exec('DELETE FROM sessions; ALTER TABLE sessions ADD COLUMN idle_until INTEGER NOT NULL DEFAULT 0');
    }
    const insert = db.prepare('INSERT OR IGNORE INTO workshops VALUES (?, ?, ?, ?, ?, ?)');
    workshops.forEach((row, index) => insert.run(...row, index));
    db.exec('COMMIT');
    if (server) db.exec('PRAGMA busy_timeout = 150');
    return { db, vault };
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    db.close();
    throw error;
  }
}

export async function createBackup(dataDir, masterKey, destination, recipient = null) {
  if (!isAbsolute(destination)) throw new Error('Укажите абсолютный путь к каталогу резервных копий.');
  const root = resolveStoragePath(destination);
  const fromData = relative(resolveStoragePath(dataDir), root);
  if (!isAbsolute(fromData) && fromData !== '..' && !fromData.startsWith('..' + sep)) {
    throw new Error('Храните резервные копии за пределами каталога действующей базы.');
  }
  const sourcePath = join(dataDir, 'studio.sqlite');
  checkDatabaseFiles(sourcePath);
  privateDir(dataDir);
  privateDir(destination);
  const name = `snapshot-${new Date().toISOString().slice(0, 10)}-${randomUUID()}`;
  const staging = join(root, `.${name}.partial`);
  const snapshot = join(root, name);
  const stagingFile = join(staging, 'studio.sqlite');
  privateDir(staging);
  try {
    closeSync(openSync(stagingFile, 'wx', 0o600));
    const source = new DatabaseSync(sourcePath, { readOnly: true, timeout: 5000, defensive: true, allowExtension: false });
    try {
      source.exec('PRAGMA trusted_schema = OFF');
      const columns = source.prepare('PRAGMA table_info(bookings)').all();
      if (!columns.some(column => column.name === 'contact_ciphertext') || columns.some(column => column.name === 'email')) {
        throw new Error('Сначала завершите миграцию исходной базы на действующую схему.');
      }
      const previous = verifyStorageKey(source, masterKey, bookingKey(masterKey), { initialize: false });
      if (previous !== protectionMode(recipient)) throw new Error('Проверьте режим защиты контактов исходной базы.');
      await backup(source, stagingFile);
    } finally {
      source.close();
    }

    const { db, vault } = await openDatabase(staging, masterKey, { recipient });
    try {
      db.exec('PRAGMA journal_mode = DELETE; DELETE FROM sessions');
      for (const row of db.prepare('SELECT * FROM bookings').iterate()) verifyBooking(vault, row);
      const check = db.prepare('PRAGMA integrity_check').all();
      if (check.length !== 1 || check[0].integrity_check !== 'ok' || db.prepare('PRAGMA foreign_key_check').get()) {
        throw new Error('Резервная копия не прошла проверку целостности SQLite.');
      }
    } finally {
      db.close();
    }
    renameSync(staging, snapshot);
    return join(snapshot, 'studio.sqlite');
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  }
}

const verifierContext = 'tihaya-forma:storage-verifier:v1';

function verifyStorageKey(db, masterKey, contactsKey, { initialize = true } = {}) {
  const verifier = db.prepare('SELECT ciphertext FROM key_verifier WHERE id = 1').get();
  if (!verifier && !initialize) throw new Error('Сначала откройте исходную базу актуальной версией приложения.');
  const legacyAdmin = verifier ? null : db.prepare('SELECT username, otp_ciphertext FROM admins LIMIT 1').get();
  try {
    if (verifier) return unseal(verifier.ciphertext, verifierContext, contactsKey);
    if (legacyAdmin) unseal(legacyAdmin.otp_ciphertext, legacyAdmin.username, masterKey);
  } catch {
    throw new Error('Ключ шифрования не соответствует базе. Восстановите исходный ключ из отдельного хранилища.');
  }
  return 'ready';
}

const protectionMode = recipient => 'ready:v2:' + (recipient?.id ?? 'local');

async function migrateProtection(db, vault, previous) {
  const next = protectionMode(vault.recipient);
  const hasTags = db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'integrity_tag');
  if (previous === next && hasTags) return;
  if (previous !== 'ready' && !(previous === protectionMode(null) && hasTags && vault.recipient)) {
    throw new Error('База требует исходный открытый ключ для заявок и прежний режим защиты.');
  }
  if (!hasTags) db.exec("ALTER TABLE bookings ADD COLUMN integrity_tag BLOB NOT NULL DEFAULT X''");
  const update = db.prepare('UPDATE bookings SET contact_ciphertext = ?, integrity_tag = ? WHERE id = ?');
  const batch = db.prepare('SELECT * FROM bookings WHERE id > ? ORDER BY id LIMIT 100');
  let after = '';
  for (let rows = batch.all(after); rows.length; rows = batch.all(after)) {
    for (const row of rows) {
      if (previous !== 'ready') verifyBooking(vault, row);
      const contacts = JSON.parse(unseal(row.contact_ciphertext, contactContext(row.id), vault.key));
      if (vault.recipient) {
        const envelope = await encryptForRecipient(vault.recipient, { ...contacts, id: row.id });
        row.contact_ciphertext = storeContact(vault, { id: row.id, envelope });
      }
      update.run(row.contact_ciphertext, bookingTag(vault, row), row.id);
      after = row.id;
    }
  }
  db.exec('DELETE FROM sessions');
  db.prepare('INSERT OR REPLACE INTO key_verifier VALUES (1, ?)').run(seal(next, verifierContext, vault.key));
}

function migratePasswords(db, key) {
  if (!db.prepare('PRAGMA table_info(admins)').all().some(column => column.name === 'password_hash')) return;
  db.exec('ALTER TABLE admins RENAME COLUMN password_hash TO password_ciphertext; DELETE FROM sessions');
  const update = db.prepare('UPDATE admins SET password_ciphertext = ? WHERE username = ?');
  for (const row of db.prepare('SELECT * FROM admins').all()) {
    if (!/^[a-f0-9]{64}$/.test(row.password_ciphertext)) throw new Error('Повреждены данные администратора.');
    const context = passwordContext(row.username, row.password_salt, row.otp_ciphertext);
    update.run(seal(row.password_ciphertext, context, passwordKey(key)), row.username);
  }
}

function migrateAdminIdentities(db, key) {
  if (db.prepare('PRAGMA table_info(admins)').all().some(column => column.name === 'identity_ciphertext')) return;
  db.exec("ALTER TABLE admins ADD COLUMN identity_ciphertext TEXT NOT NULL DEFAULT ''; DELETE FROM sessions;");
  const legacy = db.prepare('SELECT username, password_salt, password_hash, otp_ciphertext, last_step FROM admins').all();
  const insert = db.prepare(`INSERT INTO admins
    (username, password_salt, password_hash, otp_ciphertext, last_step, identity_ciphertext) VALUES (?, ?, ?, ?, ?, ?)`);
  const moveHistory = db.prepare('UPDATE booking_history SET username = ? WHERE username = ?');
  const removeLegacy = db.prepare('DELETE FROM admins WHERE username = ?');
  const identityKey = adminIdentityKey(key);
  for (const row of legacy) {
    const ref = adminLookup(key, row.username);
    const otp = unseal(row.otp_ciphertext, row.username, key);
    insert.run(ref, row.password_salt, row.password_hash, seal(otp, ref, key), row.last_step,
      seal(row.username, ref, identityKey));
    moveHistory.run(ref, row.username);
    removeLegacy.run(row.username);
  }
}

const contactContext = id => `booking:${id}`;

function migrateContacts(db, key) {
  const legacy = db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'email');
  if (!legacy) return;
  db.exec("ALTER TABLE bookings ADD COLUMN contact_ciphertext TEXT NOT NULL DEFAULT ''");
  const batch = db.prepare('SELECT id, name, email, comment FROM bookings WHERE id > ? ORDER BY id LIMIT 200');
  const update = db.prepare('UPDATE bookings SET contact_ciphertext = ? WHERE id = ?');
  let from = '';
  for (let rows = batch.all(from); rows.length; rows = batch.all(from)) {
    for (const { id, ...contacts } of rows) {
      update.run(seal(JSON.stringify(contacts), contactContext(id), key), id);
      from = id;
    }
  }
  db.exec('ALTER TABLE bookings DROP COLUMN name; ALTER TABLE bookings DROP COLUMN email; ALTER TABLE bookings DROP COLUMN comment;');
}

export function transaction(db, operation) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = operation();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export function listWorkshops(db) {
  return db.prepare('SELECT slug, title, description, duration, price FROM workshops ORDER BY position').all();
}

export function insertBooking(db, vault, booking) {
  const { id, workshop, guests, status = 'new', createdAt = Date.now() } = booking;
  const contactCiphertext = storeContact(vault, booking);
  const tag = bookingTag(vault, { id, workshop, guests, status, version: 1, created_at: createdAt, contact_ciphertext: contactCiphertext });
  return db.prepare(`INSERT INTO bookings (id, workshop, guests, contact_ciphertext, status, created_at, integrity_tag)
    VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`).run(id, workshop, guests, contactCiphertext, status, createdAt, tag).changes;
}

export async function insertPublicBooking(db, vault, booking, now = Date.now()) {
  const envelope = vault.recipient ? await encryptForRecipient(vault.recipient, booking) : null;
  return transaction(db, () => {
    const readBudget = db.prepare(`SELECT created_at FROM bookings WHERE created_at > ?
      ORDER BY created_at DESC LIMIT 1 OFFSET ?`);
    const shortWindow = 10 * 60 * 1000;
    const dailyWindow = 24 * 60 * 60 * 1000;
    const short = readBudget.get(now - shortWindow, 159);
    const daily = readBudget.get(now - dailyWindow, 999);
    if (short || daily) {
      const until = Math.max(short ? short.created_at + shortWindow : 0, daily ? daily.created_at + dailyWindow : 0);
      return Math.ceil((until - now) / 1000);
    }
    if (!insertBooking(db, vault, { ...booking, envelope, createdAt: now })) throw new Error('Booking identifier already exists');
    return 0;
  });
}

export function saveSession(db, key, session, now = Date.now()) {
  const { hash, username, expiresAt } = session;
  const ip = peerRef(key, session.ip);
  const idleUntil = Math.min(now + idleTimeout, expiresAt);
  db.prepare('INSERT INTO sessions (token_hash, username, ip, expires_at, integrity_tag, idle_until) VALUES (?, ?, ?, ?, ?, ?)')
    .run(hash, username, ip, expiresAt, sessionTag(key, { ...session, ip, idleUntil }), idleUntil);
}

export function activeSession(db, key, hash, ip, now = Date.now(), renew = false) {
  const row = db.prepare(`SELECT token_hash AS hash, username, ip, expires_at AS expiresAt,
      integrity_tag AS tag, idle_until AS idleUntil
    FROM sessions WHERE token_hash = ? AND ip = ? AND expires_at > ? AND idle_until > ?`).get(hash, peerRef(key, ip), now, now);
  if (!row || !validSessionTag(key, row)) return null;
  if (renew) {
    const idleUntil = Math.min(now + idleTimeout, row.expiresAt);
    if (idleUntil > row.idleUntil) {
      const tag = sessionTag(key, { ...row, idleUntil });
      const result = db.prepare(`UPDATE sessions SET idle_until = ?, integrity_tag = ?
        WHERE token_hash = ? AND integrity_tag = ?`).run(idleUntil, tag, hash, row.tag);
      if (!result.changes) return activeSession(db, key, hash, ip, now);
      row.idleUntil = idleUntil;
    }
  }
  return { username: row.username, hash, idleUntil: row.idleUntil };
}

export function listBookings(db, vault, status, page) {
  const counts = { new: 0, confirmed: 0, declined: 0 };
  for (const row of db.prepare('SELECT status, count(*) AS total FROM bookings GROUP BY status').all()) {
    counts[row.status] = row.total;
  }
  const total = status ? counts[status] : Object.values(counts).reduce((sum, count) => sum + count, 0);
  const where = status ? 'WHERE b.status = ?' : '';
  const bookings = db.prepare(`SELECT b.*, w.title FROM bookings b JOIN workshops w ON b.workshop = w.slug
      ${where} ORDER BY b.created_at DESC, b.id DESC LIMIT ? OFFSET ?`)
    .all(...(status ? [status] : []), pageSize, (page - 1) * pageSize)
    .map(row => {
      verifyBooking(vault, row);
      return { id: row.id, workshop: row.title, guests: row.guests, status: row.status, version: row.version, createdAt: row.created_at };
    });
  return { bookings, counts, total, page, pageSize, contactMode: vault.recipient ? 'offline' : 'local' };
}

export function releaseContact(db, vault, sessionKey, id, version, session, ip, now = Date.now()) {
  return transaction(db, () => {
    const active = activeSession(db, sessionKey, session.hash, ip, now);
    if (active?.username !== session.username) return { error: 401 };
    const row = db.prepare('SELECT * FROM bookings WHERE id = ?').get(id);
    if (!row) return { error: 404 };
    if (row.version !== version) return { error: 409 };
    // Both rolling limits cover all administrators and all sessions, including after a restart.
    db.prepare('DELETE FROM contact_reads WHERE accessed_at <= ?').run(now - 3600000);
    const reads = db.prepare('SELECT accessed_at FROM contact_reads ORDER BY accessed_at DESC LIMIT 100').all();
    const retryAt = Math.max((reads[9]?.accessed_at ?? -60000) + 60000, (reads[99]?.accessed_at ?? -3600000) + 3600000);
    if (retryAt > now) return { retryAfter: Math.ceil((retryAt - now) / 1000) };
    const contact = readContact(vault, row);
    db.prepare('INSERT INTO contact_reads (accessed_at) VALUES (?)').run(now);
    return { contact };
  });
}

export function changeStatus(db, vault, sessionKey, id, status, version, session, ip) {
  return transaction(db, () => {
    const active = activeSession(db, sessionKey, session.hash, ip, Date.now(), true);
    if (active?.username !== session.username) return { error: 401 };
    const current = db.prepare('SELECT * FROM bookings WHERE id = ?').get(id);
    if (!current) return { error: 404 };
    verifyBooking(vault, current);
    if (current.version !== version) return { error: 409 };
    if (current.status === status) return { id, status, version };
    const tag = bookingTag(vault, { ...current, status, version: version + 1 });
    db.prepare('UPDATE bookings SET status = ?, version = version + 1, integrity_tag = ? WHERE id = ?').run(status, tag, id);
    db.prepare('INSERT INTO booking_history (booking_id, username, from_status, to_status, changed_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, session.username, current.status, status, Date.now());
    return { id, status, version: version + 1 };
  });
}
