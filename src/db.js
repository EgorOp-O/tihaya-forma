import { randomBytes, randomUUID } from 'node:crypto';
import { lstatSync, mkdirSync, openSync, closeSync, renameSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { constants as sqlite, DatabaseSync } from 'node:sqlite';
import { assertPrivateLocation, resolveStoragePath } from './config.js';
import { adminIdentityKey, adminLookup, bookingKey, keyId, passwordContext, passwordKey, peerRef, seal, sessionTag, unseal, validSessionTag } from './secrets.js';
import { ageArmorHeader, protectLegacyEnvelope, bookingTag, contactContext as storedContactContext, contactVault, encryptForRecipient, readContact, storeContact, verifyBooking } from './contacts.js';
import { appendHistory, rebuildHistory, verifyHistory } from './history.js';

const workshops = [
  ['wheel', 'Гончарный круг', 'Почувствуйте ритм круга и сделайте свою первую чашу или пиалу.', 120, 75],
  ['handbuilding', 'Ручная лепка', 'Слепите чашку, вазу или тарелку и добавьте фактуру, которую придумали сами.', 120, 65],
  ['glazing', 'Роспись керамики', 'Выберите готовую форму и распишите её кистью и цветными глазурями.', 90, 55],
];

export const statuses = ['new', 'confirmed', 'declined'];
export const pageSize = 20;
const idleTimeout = 10 * 60 * 1000;

// HTTP connections require a registered verifier even if a future route omits the code.
const serverVerifiers = new WeakMap();
function verifyAction(db, session, code) {
  if (!serverVerifiers.has(db)) return null; // Offline maintenance.
  const verify = serverVerifiers.get(db);
  if (!verify) throw new Error('Не настроено подтверждение действий.');
  return verify(db, session, code);
}

const serverTables = new Map([
  ['workshops', 'r'], ['bookings', 'r'], ['admins', 'r'], ['sessions', 'rid'],
  ['login_budgets', 'rid'],
  ['protected_state', 'ri'], ['contact_reads', 'rid'], ['recovery_codes', 'rd'],
  ['booking_history', 'ri'],
]);
const serverUpdates = new Map([
  ['bookings', new Set(['status', 'version', 'integrity_tag'])],
  ['admins', new Set(['last_step', 'password_salt', 'password_ciphertext'])],
  ['sessions', new Set(['idle_until', 'integrity_tag'])],
]);
const tableActions = new Map([[sqlite.SQLITE_READ, 'r'], [sqlite.SQLITE_INSERT, 'i'], [sqlite.SQLITE_DELETE, 'd']]);

function authorizeServerSql(action, table, column, database, schemaObject) {
  if (schemaObject) return sqlite.SQLITE_DENY;
  if (action === sqlite.SQLITE_SELECT || action === sqlite.SQLITE_TRANSACTION ||
      (action === sqlite.SQLITE_FUNCTION && column === 'count')) return sqlite.SQLITE_OK;
  const operation = tableActions.get(action);
  // SQLite reports a table-only read such as count(*) with no column or database.
  const tableOnlyRead = action === sqlite.SQLITE_READ && column === '' && database === null;
  if (database !== 'main' && !tableOnlyRead) return sqlite.SQLITE_DENY;
  if (operation && serverTables.get(table)?.includes(operation)) return sqlite.SQLITE_OK;
  if (action === sqlite.SQLITE_UPDATE && serverUpdates.get(table)?.has(column)) return sqlite.SQLITE_OK;
  return sqlite.SQLITE_DENY;
}

// The public HTTP handlers never need account, session or history access.
const visitorTables = new Map([
  ['workshops', 'r'], ['bookings', 'ri'], ['booking_sources', 'rid'], ['booking_retries', 'rid'],
]);
const visitorReadColumns = new Map([
  ['workshops', new Set(['slug', 'title', 'description', 'duration', 'price', 'position'])],
  ['bookings', new Set(['id', 'workshop', 'guests', 'status', 'version', 'created_at',
    'contact_ciphertext', 'integrity_tag', 'recipient_id'])],
  ['booking_sources', new Set(['source', 'created_at'])],
  ['booking_retries', new Set(['ref', 'booking_id', 'expires_at'])],
]);

function authorizeVisitorSql(action, table, column, database, schemaObject) {
  if (schemaObject) return sqlite.SQLITE_DENY;
  if (action === sqlite.SQLITE_SELECT || action === sqlite.SQLITE_TRANSACTION) return sqlite.SQLITE_OK;
  if (action === sqlite.SQLITE_READ && !visitorReadColumns.get(table)?.has(column)) return sqlite.SQLITE_DENY;
  const operation = tableActions.get(action);
  return database === 'main' && operation && visitorTables.get(table)?.includes(operation)
    ? sqlite.SQLITE_OK : sqlite.SQLITE_DENY;
}

export function openVisitorStore(dataDir, vault) {
  const path = join(dataDir, 'studio.sqlite');
  checkDatabaseFiles(path);
  const connection = new DatabaseSync(path, { timeout: 150, defensive: true, allowExtension: false });
  try {
    connection.exec('PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA temp_store = MEMORY');
    connection.setAuthorizer(authorizeVisitorSql);
    const lookup = connection.prepare('SELECT 1 FROM workshops WHERE slug = ?');
    const catalog = connection.prepare(catalogSql);
    const write = preparePublicWriter(connection);
    return Object.freeze({
      workshops: () => catalog.all(),
      hasWorkshop: slug => Boolean(lookup.get(slug)),
      book: (fields, source, retry) => write(vault, fields, Date.now(), source, retry),
      close: () => connection.close(),
    });
  } catch (error) {
    connection.close();
    throw error;
  }
}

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

export function holdStorageLease(dataDir, exclusive = false) {
  privateDir(dataDir);
  const path = join(dataDir, 'maintenance.sqlite');
  try { closeSync(openSync(path, 'wx', 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  checkDatabaseFiles(path);
  const lease = new DatabaseSync(path, { timeout: 500, defensive: true, allowExtension: false });
  try {
    lease.exec(exclusive ? 'BEGIN EXCLUSIVE' : 'BEGIN');
    lease.prepare('PRAGMA schema_version').get();
    return lease;
  } catch {
    lease.close();
    throw new Error('Хранилище занято. Остановите приложение перед ротацией ключа.');
  }
}

export async function openDatabase(dataDir, masterKey, { server = false, recipient = null, confirmAction } = {}) {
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
      PRAGMA temp_store = MEMORY;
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
      CREATE TABLE IF NOT EXISTS login_budgets (
        scope TEXT NOT NULL, subject TEXT NOT NULL, attempts INTEGER NOT NULL,
        window_end INTEGER NOT NULL, next_at INTEGER NOT NULL, PRIMARY KEY (scope, subject)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS login_budgets_expiry ON login_budgets(window_end);
      CREATE TABLE IF NOT EXISTS booking_sources (
        id INTEGER PRIMARY KEY, source TEXT NOT NULL, created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS booking_sources_window ON booking_sources(source, created_at DESC);
      CREATE INDEX IF NOT EXISTS booking_sources_expiry ON booking_sources(created_at);
      CREATE TABLE IF NOT EXISTS booking_retries (
        ref TEXT PRIMARY KEY, booking_id TEXT NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS booking_retries_expiry ON booking_retries(expires_at);
      CREATE TABLE IF NOT EXISTS protected_state (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS contact_reads (
        id INTEGER PRIMARY KEY, accessed_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS recovery_codes (
        username TEXT NOT NULL REFERENCES admins(username), digest TEXT NOT NULL,
        integrity_tag TEXT NOT NULL, PRIMARY KEY (username, digest)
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
    await migrateProtection(db, vault, previous, masterKey);
    migrateAdminIdentities(db, masterKey);
    migratePasswords(db, masterKey);
    if (!db.prepare('PRAGMA table_info(booking_history)').all().some(column => column.name === 'history_tag')) {
      if (previous.startsWith('ready:v3:')) throw new Error('Отсутствует цепочка журнала статусов.');
      db.exec("ALTER TABLE booking_history ADD COLUMN history_tag TEXT NOT NULL DEFAULT ''");
    }
    if (previous.startsWith('ready:v3:')) verifyHistory(db, vault.key);
    else rebuildHistory(db, vault.key);
    const traffic = db.prepare("SELECT value FROM protected_state WHERE name = 'traffic'").get();
    if (!traffic && previous.startsWith('ready:v3:')) throw new Error('Отсутствует ключ ограничений.');
    vault.trafficKey = traffic ? Buffer.from(unseal(traffic.value, 'traffic', vault.key), 'hex') : randomBytes(32);
    if (!traffic) db.prepare("INSERT INTO protected_state VALUES ('traffic', ?)").run(seal(vault.trafficKey.toString('hex'), 'traffic', vault.key));
    db.exec('DROP TABLE IF EXISTS login_attempts');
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
    if (server) {
      db.exec('PRAGMA busy_timeout = 150');
      db.setAuthorizer(authorizeServerSql);
      serverVerifiers.set(db, confirmAction);
    }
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
      source.exec('PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY');
      const columns = source.prepare('PRAGMA table_info(bookings)').all();
      if (!columns.some(column => column.name === 'contact_ciphertext') || columns.some(column => column.name === 'email')) {
        throw new Error('Сначала завершите миграцию исходной базы на действующую схему.');
      }
      const previous = verifyStorageKey(source, masterKey, bookingKey(masterKey), { initialize: false });
      if (previous !== protectionMode(masterKey, recipient)) throw new Error('Проверьте режим защиты контактов исходной базы.');
      source.prepare('VACUUM INTO ?').run(stagingFile);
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

export function databaseUsesKey(dataDir, masterKey) {
  const path = join(dataDir, 'studio.sqlite');
  checkDatabaseFiles(path);
  const db = new DatabaseSync(path, { readOnly: true, timeout: 5000, defensive: true, allowExtension: false });
  try {
    db.exec('PRAGMA trusted_schema = OFF');
    const verifier = db.prepare('SELECT ciphertext FROM key_verifier WHERE id = 1').get();
    if (!verifier) throw new Error('В базе отсутствует проверочный шифротекст.');
    try { unseal(verifier.ciphertext, verifierContext, bookingKey(masterKey)); }
    catch { return false; }
    return true;
  } finally { db.close(); }
}

export async function rotateDatabaseKey(dataDir, oldKey, newKey, recipient) {
  if (databaseUsesKey(dataDir, newKey)) return;
  const { db, vault } = await openDatabase(dataDir, oldKey, { recipient });
  const next = contactVault(newKey, recipient);
  try {
    transaction(db, () => {
      verifyStorageKey(db, oldKey, vault.key, { initialize: false });
      verifyHistory(db, vault.key);
      db.exec('DELETE FROM sessions');
      const read = db.prepare('SELECT * FROM bookings WHERE id > ? ORDER BY id LIMIT 200');
      const update = db.prepare('UPDATE bookings SET contact_ciphertext = ?, integrity_tag = ? WHERE id = ?');
      let after = '';
      for (let rows = read.all(after); rows.length; rows = read.all(after)) {
        for (const row of rows) {
          verifyBooking(vault, row);
          const context = storedContactContext(row.id, row.recipient_id);
          row.contact_ciphertext = seal(unseal(row.contact_ciphertext, context, vault.key), context, next.key);
          update.run(row.contact_ciphertext, bookingTag(next, row), row.id);
          after = row.id;
        }
      }
      const insert = db.prepare(`INSERT INTO admins
        (username, password_salt, password_ciphertext, otp_ciphertext, last_step, identity_ciphertext) VALUES (?, ?, ?, ?, ?, ?)`);
      const move = db.prepare('UPDATE booking_history SET username = ? WHERE username = ?');
      const moveCodes = db.prepare('UPDATE recovery_codes SET username = ? WHERE username = ?');
      const remove = db.prepare('DELETE FROM admins WHERE username = ?');
      for (const row of db.prepare('SELECT * FROM admins').all()) {
        const name = unseal(row.identity_ciphertext, row.username, adminIdentityKey(oldKey));
        const ref = adminLookup(newKey, name);
        const otp = seal(unseal(row.otp_ciphertext, row.username, oldKey), ref, newKey);
        const hash = unseal(row.password_ciphertext, passwordContext(row.username, row.password_salt, row.otp_ciphertext), passwordKey(oldKey));
        insert.run(ref, row.password_salt, seal(hash, passwordContext(ref, row.password_salt, otp), passwordKey(newKey)),
          otp, row.last_step, seal(name, ref, adminIdentityKey(newKey)));
        move.run(ref, row.username);
        moveCodes.run(ref, row.username);
        remove.run(row.username);
      }
      rebuildHistory(db, next.key);
      db.prepare("UPDATE protected_state SET value = ? WHERE name = 'traffic'")
        .run(seal(vault.trafficKey.toString('hex'), 'traffic', next.key));
      db.prepare('UPDATE key_verifier SET ciphertext = ? WHERE id = 1')
        .run(seal(protectionMode(newKey, recipient), verifierContext, next.key));
    });
  } finally { db.close(); }
}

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

const protectionMode = (master, recipient) => `ready:v3:${keyId(master)}:${recipient ? 'offline' : 'local'}`;

async function migrateProtection(db, vault, previous, master) {
  const next = protectionMode(master, vault.recipient);
  const v3 = previous.startsWith('ready:v3:');
  const hasTags = db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'integrity_tag');
  const hasRecipient = db.prepare('PRAGMA table_info(bookings)').all().some(column => column.name === 'recipient_id');
  if (previous === next && hasTags && hasRecipient) return;
  const mode = /^ready:v[23]:(?:[a-f0-9]{32}:)?(local|offline|[a-f0-9]{64})$/.exec(previous)?.[1];
  if ((previous !== 'ready' && (!mode || !hasTags || (v3 && !hasRecipient)))
      || (mode && mode !== 'local' && !vault.recipient)) {
    throw new Error('База требует открытый ключ для заявок и прежний режим защиты.');
  }
  if (!hasTags) db.exec("ALTER TABLE bookings ADD COLUMN integrity_tag BLOB NOT NULL DEFAULT X''");
  if (!hasRecipient) db.exec('ALTER TABLE bookings ADD COLUMN recipient_id TEXT');
  const update = db.prepare('UPDATE bookings SET contact_ciphertext = ?, integrity_tag = ?, recipient_id = ? WHERE id = ?');
  const batch = db.prepare('SELECT * FROM bookings WHERE id > ? ORDER BY id LIMIT 100');
  let after = '';
  for (let rows = batch.all(after); rows.length; rows = batch.all(after)) {
    for (const row of rows) {
      if (previous !== 'ready') verifyBooking(vault, row, !v3);
      row.recipient_id = v3 ? row.recipient_id : (mode && mode !== 'local' ? mode : null);
      if (vault.recipient && !row.recipient_id) {
        const contacts = JSON.parse(unseal(row.contact_ciphertext, contactContext(row.id), vault.key));
        row.recipient_id = vault.recipient.id;
        const envelope = await encryptForRecipient(vault.recipient, { ...contacts, id: row.id });
        row.contact_ciphertext = storeContact(vault, { id: row.id, envelope });
      }
      update.run(row.contact_ciphertext, bookingTag(vault, row), row.recipient_id, row.id);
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

const catalogSql = 'SELECT slug, title, description, duration, price FROM workshops ORDER BY position';

export function purgeBookings(db, vault, before) {
  return transaction(db, () => {
    verifyHistory(db, vault.key);
    db.prepare('DELETE FROM booking_retries WHERE expires_at <= ?').run(Date.now());
    db.prepare('DELETE FROM booking_history WHERE booking_id IN (SELECT id FROM bookings WHERE created_at < ?)').run(before);
    const result = db.prepare('DELETE FROM bookings WHERE created_at < ?').run(before);
    if (result.changes) rebuildHistory(db, vault.key);
    return result.changes;
  });
}

export function exportBookings(db, vault) {
  db.exec('BEGIN');
  try {
    verifyHistory(db, vault.key);
    const bookings = db.prepare('SELECT * FROM bookings ORDER BY created_at, id').all();
    for (const row of bookings) verifyBooking(vault, row);
    const history = db.prepare('SELECT * FROM booking_history ORDER BY id').all();
    db.exec('COMMIT');
    return { format: 1, bookings: bookings.map(row => ({ ...row, integrity_tag: Buffer.from(row.integrity_tag).toString('hex') })), history };
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

const insertSql = `INSERT INTO bookings (id, workshop, guests, contact_ciphertext, status, created_at, integrity_tag, recipient_id)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`;

export function insertBooking(db, vault, booking) {
  return saveBooking(db.prepare(insertSql), vault, booking);
}

function saveBooking(statement, vault, booking) {
  const { id, workshop, guests, status = 'new', createdAt = Date.now() } = booking;
  const contactCiphertext = storeContact(vault, booking);
  const recipientId = vault.recipient?.id ?? null;
  const tag = bookingTag(vault, { id, workshop, guests, status, version: 1, created_at: createdAt,
    contact_ciphertext: contactCiphertext, recipient_id: recipientId });
  return statement.run(id, workshop, guests, contactCiphertext, status, createdAt, tag, recipientId).changes;
}

// Prepare every public operation before serving HTTP. Only bind data after that.
function preparePublicWriter(db) {
  const begin = db.prepare('BEGIN IMMEDIATE');
  const commit = db.prepare('COMMIT');
  const rollback = db.prepare('ROLLBACK');
  const expireRetries = db.prepare('DELETE FROM booking_retries WHERE expires_at <= ?');
  const lookup = db.prepare(`SELECT b.id, b.workshop, b.guests, b.status, b.version, b.created_at,
    b.contact_ciphertext, b.integrity_tag, b.recipient_id
    FROM booking_retries r JOIN bookings b ON b.id = r.booking_id WHERE r.ref = ?`);
  const readBudget = db.prepare(`SELECT created_at FROM bookings WHERE created_at > ?
    ORDER BY created_at DESC LIMIT 1 OFFSET ?`);
  const expireSources = db.prepare('DELETE FROM booking_sources WHERE created_at <= ?');
  const readSource = db.prepare(`SELECT created_at FROM booking_sources WHERE source = ?
    ORDER BY created_at DESC LIMIT 1 OFFSET 119`);
  const insert = db.prepare(insertSql);
  const addSource = db.prepare('INSERT INTO booking_sources (source, created_at) VALUES (?, ?)');
  const addRetry = db.prepare('INSERT INTO booking_retries (ref, booking_id, expires_at) VALUES (?, ?, ?)');

  function record(vault, booking, now, source, retryRef) {
    if (retryRef) {
      expireRetries.run(now);
      const previous = lookup.get(retryRef);
      if (previous) {
        verifyBooking(vault, previous);
        return { id: previous.id };
      }
    }
    const shortWindow = 10 * 60 * 1000;
    const dailyWindow = 24 * 60 * 60 * 1000;
    const short = readBudget.get(now - shortWindow, 159);
    const daily = readBudget.get(now - dailyWindow, 999);
    expireSources.run(now - dailyWindow);
    const sourceDaily = source && readSource.get(source);
    if (short || daily || sourceDaily) {
      const until = Math.max(short ? short.created_at + shortWindow : 0, daily ? daily.created_at + dailyWindow : 0,
        sourceDaily ? sourceDaily.created_at + dailyWindow : 0);
      return { retryAfter: Math.ceil((until - now) / 1000) };
    }
    if (!saveBooking(insert, vault, booking)) throw new Error('Booking identifier already exists');
    if (source) addSource.run(source, now);
    if (retryRef) addRetry.run(retryRef, booking.id, now + 3600000);
    return { id: booking.id };
  }

  return async (vault, { id, workshop, guests, name, email, comment }, now, source, retryRef) => {
    const booking = { id, workshop, guests, name, email, comment, createdAt: now, status: 'new' };
    if (vault.recipient) booking.envelope = await encryptForRecipient(vault.recipient, booking);
    // Keep the entire transaction synchronous even when two encryptions finish together.
    begin.run();
    try {
      const result = record(vault, booking, now, source, retryRef);
      commit.run();
      return result;
    } catch (error) {
      if (db.isTransaction) rollback.run();
      throw error;
    }
  };
}

export async function insertPublicBooking(db, vault, booking, now = Date.now(), source = null, retryRef = null) {
  return preparePublicWriter(db)(vault, booking, now, source, retryRef);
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

export function revokeSessions(db, signingKey, session, ip, code) {
  if (!serverVerifiers.has(db)) throw new Error('Для отзыва сеансов нужно подтверждение.');
  return transaction(db, () => {
    if (activeSession(db, signingKey, session.hash, ip)?.username !== session.username) return { error: 401 };
    const denied = verifyAction(db, session, code);
    if (denied) return denied;
    db.prepare('DELETE FROM sessions WHERE username = ?').run(session.username);
    return {};
  });
}

export function listBookings(db, vault, status, page) {
  verifyHistory(db, vault.key);
  const counts = { new: 0, confirmed: 0, declined: 0 };
  for (const row of db.prepare('SELECT status, count(*) AS total FROM bookings GROUP BY status').all()) {
    counts[row.status] = row.total;
  }
  const total = status ? counts[status] : Object.values(counts).reduce((sum, count) => sum + count, 0);
  const bookings = db.prepare(`SELECT b.*, w.title FROM bookings b JOIN workshops w ON b.workshop = w.slug
      WHERE (? IS NULL OR b.status = ?) ORDER BY b.created_at DESC, b.id DESC LIMIT ? OFFSET ?`)
    .all(status || null, status || null, pageSize, (page - 1) * pageSize)
    .map(row => {
      verifyBooking(vault, row);
      return { id: row.id, workshop: row.title, guests: row.guests, status: row.status, version: row.version, createdAt: row.created_at };
    });
  return { bookings, counts, total, page, pageSize, contactMode: vault.recipient ? 'offline' : 'local' };
}

export function releaseContact(db, vault, sessionKey, id, version, session, ip, now = Date.now(), code) {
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
    const denied = verifyAction(db, session, code);
    if (denied) return denied;
    const contact = readContact(vault, row);
    db.prepare('INSERT INTO contact_reads (accessed_at) VALUES (?)').run(now);
    return { contact };
  });
}

export function changeStatus(db, vault, sessionKey, id, status, version, session, ip, code) {
  return transaction(db, () => {
    const active = activeSession(db, sessionKey, session.hash, ip, Date.now(), true);
    if (active?.username !== session.username) return { error: 401 };
    const current = db.prepare('SELECT * FROM bookings WHERE id = ?').get(id);
    if (!current) return { error: 404 };
    verifyBooking(vault, current);
    verifyHistory(db, vault.key);
    if (current.version !== version) return { error: 409 };
    const denied = verifyAction(db, session, code);
    if (denied) return denied;
    if (current.status === status) return { id, status, version };
    const tag = bookingTag(vault, { ...current, status, version: version + 1 });
    db.prepare('UPDATE bookings SET status = ?, version = version + 1, integrity_tag = ? WHERE id = ?').run(status, tag, id);
    appendHistory(db, vault.key, { bookingId: id, username: session.username, from: current.status, to: status, at: Date.now() });
    return { id, status, version: version + 1 };
  });
}

// Maintenance connection only. A single transaction also protects interrupted upgrades.
export async function upgradeLegacyContacts(db, vault) {
  if (!vault.recipient?.encrypter) throw new Error('Нужен гибридный ключ age.');
  db.exec('BEGIN IMMEDIATE');
  try {
    verifyHistory(db, vault.key);
    const batch = db.prepare('SELECT * FROM bookings WHERE id > ? ORDER BY id LIMIT 64');
    const update = db.prepare('UPDATE bookings SET recipient_id = ?, contact_ciphertext = ?, integrity_tag = ? WHERE id = ?');
    let after = '';
    let changed = 0;
    for (let rows = batch.all(after); rows.length; rows = batch.all(after)) {
      for (const row of rows) {
        after = row.id;
        const { envelope } = readContact(vault, row);
        if (envelope.startsWith(ageArmorHeader)) continue;
        const wrapped = await protectLegacyEnvelope(vault.recipient, row.id, row.recipient_id, envelope);
        row.recipient_id = vault.recipient.id;
        row.contact_ciphertext = storeContact(vault, { id: row.id, envelope: wrapped });
        update.run(row.recipient_id, row.contact_ciphertext, bookingTag(vault, row), row.id);
        changed++;
      }
    }
    db.exec('COMMIT');
    return changed;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}
