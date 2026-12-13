import { lstatSync, mkdirSync, openSync, closeSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const workshops = [
  ['wheel', 'Гончарный круг', 'Почувствуйте ритм круга и сделайте свою первую чашу или пиалу.', 120, 75],
  ['handbuilding', 'Ручная лепка', 'Слепите чашку, вазу или тарелку и добавьте фактуру, которую придумали сами.', 120, 65],
  ['glazing', 'Роспись керамики', 'Выберите готовую форму и распишите её кистью и цветными глазурями.', 90, 55],
];

export const statuses = ['new', 'confirmed', 'declined'];
export const pageSize = 20;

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
  const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(windowsAcl, 'utf16le').toString('base64')],
    { windowsHide: true, timeout: 10000, env: { ...process.env, PSModulePath: join(dirname(shell), 'Modules'), FORMA_ACL_PATH: path,
      FORMA_ACL_DIRECTORY: isDirectory ? '1' : '0', FORMA_ACL_CREATE: created ? '1' : '0' } });
  if (result.status !== 0) throw new Error('Проверьте Windows ACL: APP_DATA_DIR должен быть приватным каталогом текущей учётной записи.');
}

export function privateDir(path) {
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

export function openDatabase(dataDir) {
  privateDir(dataDir);
  const path = join(dataDir, 'studio.sqlite');
  try { closeSync(openSync(path, 'wx', 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  privateFile(path);
  const db = new DatabaseSync(path, { timeout: 5000, defensive: true, allowExtension: false });
  db.exec(`
    PRAGMA trusted_schema = OFF;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS workshops (
      slug TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
      duration INTEGER NOT NULL, price INTEGER NOT NULL, position INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS bookings (
      id TEXT PRIMARY KEY, workshop TEXT NOT NULL REFERENCES workshops(slug),
      name TEXT NOT NULL, email TEXT NOT NULL, guests INTEGER NOT NULL CHECK(guests BETWEEN 1 AND 4),
      comment TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','confirmed','declined')),
      version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS bookings_created ON bookings(created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS bookings_status ON bookings(status, created_at DESC, id DESC);
    CREATE TABLE IF NOT EXISTS admins (
      username TEXT PRIMARY KEY, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
      otp_ciphertext TEXT NOT NULL, last_step INTEGER NOT NULL DEFAULT -1
    ) STRICT;
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES admins(username),
      ip TEXT NOT NULL, expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(username);
    CREATE TABLE IF NOT EXISTS booking_history (
      id INTEGER PRIMARY KEY, booking_id TEXT NOT NULL REFERENCES bookings(id),
      username TEXT NOT NULL REFERENCES admins(username), from_status TEXT NOT NULL,
      to_status TEXT NOT NULL, changed_at INTEGER NOT NULL
    ) STRICT;
  `);
  transaction(db, () => {
    const insert = db.prepare('INSERT OR IGNORE INTO workshops VALUES (?, ?, ?, ?, ?, ?)');
    workshops.forEach((row, index) => insert.run(...row, index));
  });
  return db;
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

export function listBookings(db, status, page) {
  const counts = { new: 0, confirmed: 0, declined: 0 };
  for (const row of db.prepare('SELECT status, count(*) AS total FROM bookings GROUP BY status').all()) {
    counts[row.status] = row.total;
  }
  const total = status ? counts[status] : Object.values(counts).reduce((sum, count) => sum + count, 0);
  const where = status ? 'WHERE b.status = ?' : '';
  const bookings = db.prepare(`SELECT b.id, w.title AS workshop, b.name, b.email, b.guests, b.comment,
      b.status, b.version, b.created_at AS createdAt FROM bookings b JOIN workshops w ON b.workshop = w.slug
      ${where} ORDER BY b.created_at DESC, b.id DESC LIMIT ? OFFSET ?`)
    .all(...(status ? [status] : []), pageSize, (page - 1) * pageSize);
  return { bookings, counts, total, page, pageSize };
}

export function changeStatus(db, id, status, version, username) {
  return transaction(db, () => {
    const current = db.prepare('SELECT status, version FROM bookings WHERE id = ?').get(id);
    if (!current) return { error: 404 };
    if (current.version !== version) return { error: 409 };
    if (current.status === status) return { id, status, version };
    db.prepare('UPDATE bookings SET status = ?, version = version + 1 WHERE id = ?').run(status, id);
    db.prepare('INSERT INTO booking_history (booking_id, username, from_status, to_status, changed_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, username, current.status, status, Date.now());
    return { id, status, version: version + 1 };
  });
}
