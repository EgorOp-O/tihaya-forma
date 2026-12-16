import { createHash, createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { readSingleFile } from './files.js';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { Secret, TOTP } from 'otpauth';
import { assertPrivateLocation, resolveStoragePath } from './config.js';
import { activeSession, privateDir, privateFile, rotateDatabaseKey, saveSession, transaction } from './db.js';
import { adminIdentityKey, adminLookup, passwordContext, passwordKey, readServiceCredential, scopedRef, seal, unseal } from './secrets.js';
import { windowsProtect } from './windows-secrets.js';

const scryptAsync = promisify(scrypt);
const sessionSeconds = 30 * 60;
const passwordOptions = { N: 2 ** 17, r: 8, p: 1, maxmem: 160 * 1024 * 1024 };
const dummySalt = randomBytes(16).toString('hex');
const dummyHash = randomBytes(32);
const loginWindow = 10 * 60 * 1000;
const loginPolicies = [['global', 120, 0], ['source', 24, 4], ['username', 12, 4]];
const dpapiHeader = Buffer.from('forma-dpapi-v1\n');
export const usernameFormat = /^[a-z0-9][a-z0-9_-]{2,31}$/;
export const otpFormat = /^[0-9]{6}$/;
export const recoveryFormat = /^[A-Za-z0-9_-]{27}$/;

function validateStoragePath(config) {
  const path = resolveStoragePath(config.otpKeyFile);
  assertPrivateLocation(path);
  const fromData = relative(resolveStoragePath(config.dataDir), path);
  if (!isAbsolute(fromData) && fromData !== '..' && !fromData.startsWith(`..${sep}`)) {
    throw new Error('Храните OTP_ENCRYPTION_KEY_FILE отдельно от базы.');
  }
}

export function createStorageKey(config) {
  if (config.protectedCredentials) throw new Error('Создайте зашифрованный ключ через systemd-creds.');
  if (!config.production || !config.otpKeyFile) throw new Error('Укажите APP_MODE=production и OTP_ENCRYPTION_KEY_FILE.');
  validateStoragePath(config);
  if (existsSync(join(config.dataDir, 'studio.sqlite'))) {
    throw new Error('База уже существует. Используйте её исходный ключ.');
  }
  privateDir(dirname(config.otpKeyFile));
  writeFileSync(config.otpKeyFile, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 });
  privateFile(config.otpKeyFile);
}

function needsExistingKey(dataDir) {
  const path = join(dataDir, 'studio.sqlite');
  if (!existsSync(path)) return false;
  privateFile(path);
  const database = new DatabaseSync(path, { readOnly: true, defensive: true, allowExtension: false });
  try {
    database.exec('PRAGMA trusted_schema = OFF');
    const tables = database.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all().map(row => row.name);
    return tables.includes('key_verifier') || (tables.includes('admins') && Boolean(database.prepare('SELECT 1 FROM admins LIMIT 1').get()));
  } finally {
    database.close();
  }
}

function encodeLocalKey(key) {
  if (process.platform !== 'win32') return key;
  return Buffer.concat([dpapiHeader, windowsProtect(key, 'protect')]);
}

function readLocalKey(path) {
  const stored = readSingleFile(path, 64 * 1024).body;
  if (process.platform === 'win32') {
    if (stored.subarray(0, dpapiHeader.length).equals(dpapiHeader)) {
      return windowsProtect(stored.subarray(dpapiHeader.length), 'unprotect');
    }
    if (stored.length === 32) {
      const replacement = path + '.' + randomUUID();
      try {
        writeFileSync(replacement, encodeLocalKey(stored), { flag: 'wx', mode: 0o600 });
        privateFile(replacement);
        renameSync(replacement, path);
      } finally {
        rmSync(replacement, { force: true });
      }
    }
  }
  return stored;
}

function readStorageKey(path, managed) {
  if (!managed) privateFile(path);
  const bytes = managed ? readServiceCredential(path) : readSingleFile(path, 128).body;
  try {
    const encoded = bytes.toString('utf8');
    if (!/^[a-f0-9]{64}(?:\r?\n)?$/i.test(encoded)) throw new Error('В файле ключа ожидаются 64 hex-символа.');
    return Buffer.from(encoded.trim(), 'hex');
  } finally { bytes.fill(0); }
}

export function getOtpKey(config) {
  if (config.otpKey) return config.otpKey;
  if (config.production) {
    validateStoragePath(config);
    return readStorageKey(config.otpKeyFile, config.protectedCredentials);
  }
  privateDir(config.dataDir);
  const path = join(config.dataDir, 'otp.key');
  if (!existsSync(path)) {
    if (needsExistingKey(config.dataDir)) throw new Error('Восстановите исходный otp.key для существующей базы.');
    const key = randomBytes(32);
    try {
      writeFileSync(path, encodeLocalKey(key), { flag: 'wx', mode: 0o600 });
      privateFile(path);
      return key;
    }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  privateFile(path);
  const key = readLocalKey(path);
  if (key.length !== 32) throw new Error('Повреждён локальный ключ шифрования.');
  return key;
}

function syncPath(path) {
  const fd = openSync(path, 'r');
  try { fsyncSync(fd); }
  finally { closeSync(fd); }
}

export async function rotateStorageKey(config, recipient) {
  const oldKey = getOtpKey(config);
  if (config.protectedCredentials) {
    const next = readStorageKey(join(dirname(config.otpKeyFile), 'storage.next'), true);
    await rotateDatabaseKey(config.dataDir, oldKey, next, recipient);
    return;
  }
  const path = config.production ? config.otpKeyFile : join(config.dataDir, 'otp.key');
  if (!path) throw new Error('Для ротации настройте файловый ключ.');
  privateFile(path);
  const pending = path + '.pending';
  if (!existsSync(pending)) {
    const key = randomBytes(32);
    const stored = config.production ? key.toString('hex') : encodeLocalKey(key);
    writeFileSync(pending, stored, { flag: 'wx', mode: 0o600, flush: true });
    if (process.platform !== 'win32') syncPath(dirname(path));
  }
  privateFile(pending);
  const next = config.production ? readStorageKey(pending, false) : readLocalKey(pending);
  if (next.length !== 32) throw new Error('Проверьте подготовленный файл ключа.');
  await rotateDatabaseKey(config.dataDir, oldKey, next, recipient);
  renameSync(pending, path);
  if (process.platform !== 'win32') syncPath(dirname(path));
}

function derivePassword(password, salt) {
  return scryptAsync(password, Buffer.from(salt, 'hex'), 32, passwordOptions);
}

export async function provisionAdmin(db, key, username, reset, trafficKey = null) {
  const ref = adminLookup(key, username);
  const password = randomBytes(24).toString('base64url');
  const salt = randomBytes(16).toString('hex');
  const hash = (await derivePassword(password, salt)).toString('hex');
  const otp = new TOTP({ issuer: 'Тихая форма', label: username, secret: new Secret({ size: 20 }) });
  const ciphertext = seal(otp.secret.base32, ref, key);
  const verifier = seal(hash, passwordContext(ref, salt, ciphertext), passwordKey(key));
  const recoveryCodes = trafficKey ? Array.from({ length: 8 }, () => randomBytes(20).toString('base64url')) : [];
  transaction(db, () => {
    if (!reset) {
      const { changes } = db.prepare(`INSERT OR IGNORE INTO admins
        (username, password_salt, password_ciphertext, otp_ciphertext, identity_ciphertext) VALUES (?, ?, ?, ?, ?)`)
        .run(ref, salt, verifier, ciphertext, seal(username, ref, adminIdentityKey(key)));
      if (!changes) throw new Error('Такой администратор уже существует.');
    } else {
      const { changes } = db.prepare('UPDATE admins SET password_salt = ?, password_ciphertext = ?, otp_ciphertext = ?, last_step = -1 WHERE username = ?')
        .run(salt, verifier, ciphertext, ref);
      if (!changes) throw new Error('Администратор не найден.');
      db.prepare('DELETE FROM sessions WHERE username = ?').run(ref);
    }
    db.prepare('DELETE FROM recovery_codes WHERE username = ?').run(ref);
    const insert = db.prepare('INSERT INTO recovery_codes VALUES (?, ?, ?)');
    for (const code of recoveryCodes) {
      const digest = scopedRef(trafficKey, 'recovery-code', code);
      insert.run(ref, digest, scopedRef(trafficKey, 'recovery-owner', username + ':' + digest));
    }
  });
  return { password, otpSecret: otp.secret.base32, recoveryCodes };
}

const hashToken = token => createHash('sha256').update(token).digest('hex');

export function reserveLoginAttempt(db, source, username, now = Date.now()) {
  return transaction(db, () => {
    db.prepare('DELETE FROM login_budgets WHERE window_end <= ?').run(now);
    const read = db.prepare('SELECT * FROM login_budgets WHERE scope = ? AND subject = ?');
    const save = db.prepare(`INSERT OR REPLACE INTO login_budgets
      (scope, subject, attempts, window_end, next_at) VALUES (?, ?, ?, ?, ?)`);
    const subjects = { global: '', source, username };
    const budgets = loginPolicies.map(([scope, max, grace]) => {
      const subject = subjects[scope];
      const state = read.get(scope, subject);
      const attempts = state?.attempts ?? 0;
      const end = state?.window_end ?? now + loginWindow;
      const retryAt = attempts >= max ? end : state?.next_at ?? now;
      return { scope, subject, attempts: attempts + 1, end, retryAt, grace };
    });
    const retry = Math.max(...budgets.map(budget => budget.retryAt)) - now;
    if (retry > 0) return Math.ceil(retry / 1000);
    for (const { scope, subject, attempts, end, grace } of budgets) {
      const backoff = grace && attempts >= grace ? Math.min(60, 2 ** (attempts - grace)) * 1000 : 0;
      save.run(scope, subject, attempts, end, Math.min(end, now + backoff));
    }
    return 0;
  });
}

async function passwordMatches(key, ref, admin, password) {
  const candidate = await derivePassword(password, admin?.password_salt ?? dummySalt);
  let expected = dummyHash;
  try {
    if (admin) expected = Buffer.from(unseal(admin.password_ciphertext,
      passwordContext(ref, admin.password_salt, admin.otp_ciphertext), passwordKey(key)), 'hex');
    return expected.length === candidate.length && timingSafeEqual(candidate, expected) && Boolean(admin);
  } finally {
    candidate.fill(0);
    if (expected !== dummyHash) expected.fill(0);
  }
}

function consumeSecondFactor(db, key, ref, admin, code, timestamp, recovery) {
  if (recovery) {
    const { trafficKey, username } = recovery;
    const digest = scopedRef(trafficKey, 'recovery-code', code);
    if (!db.prepare('SELECT 1 FROM admins WHERE username = ? AND password_ciphertext = ?').get(ref, admin.password_ciphertext)) return false;
    const tag = scopedRef(trafficKey, 'recovery-owner', username + ':' + digest);
    return db.prepare('DELETE FROM recovery_codes WHERE username = ? AND digest = ? AND integrity_tag = ?')
      .run(ref, digest, tag).changes === 1;
  }
  const otp = new TOTP({ secret: Secret.fromBase32(unseal(admin.otp_ciphertext, ref, key)) });
  const delta = otp.validate({ token: code, window: 0, timestamp });
  if (delta === null) return false;
  const step = Math.floor(timestamp / (otp.period * 1000)) + delta;
  return db.prepare('UPDATE admins SET last_step = ? WHERE username = ? AND last_step < ? AND password_ciphertext = ?')
    .run(step, ref, step, admin.password_ciphertext).changes === 1;
}

// Called inside the same SQLite transaction as the protected operation.
export function confirmAdminAction(db, key, session, code, now = Date.now(), approval = null) {
  if (!db.isTransaction) throw new Error('Для подтверждения нужна транзакция.');
  const ref = session.username;
  if (approval && !accountApproved(db, key, ref, approval)) return { error: 401 };
  const budget = db.prepare("SELECT attempts, window_end FROM login_budgets WHERE scope = 'confirmation' AND subject = ?")
    .get(ref);
  const recent = budget && budget.window_end > now;
  const attempts = recent ? budget.attempts : 0;
  const end = recent ? budget.window_end : now + loginWindow;
  if (attempts >= 5) return { error: 429, retryAfter: Math.ceil((end - now) / 1000) };
  const admin = db.prepare('SELECT password_ciphertext, otp_ciphertext FROM admins WHERE username = ?').get(ref);
  if (!admin || typeof code !== 'string' || !otpFormat.test(code)
      || !consumeSecondFactor(db, key, ref, admin, code, now, null)) {
    db.prepare(`INSERT OR REPLACE INTO login_budgets (scope, subject, attempts, window_end, next_at)
      VALUES ('confirmation', ?, ?, ?, 0)`).run(ref, attempts + 1, end);
    if (attempts + 1 >= 5) {
      db.prepare('DELETE FROM sessions WHERE username = ?').run(ref);
      return { error: 401 };
    }
    return { error: 403 };
  }
  if (budget) db.prepare("DELETE FROM login_budgets WHERE scope = 'confirmation' AND subject = ?").run(ref);
  return null;
}

// Pin one enrollment outside SQLite. Stable across storage-key rotation and password changes.
export function enrollmentApproval(username, secret, certificate) {
  if (!usernameFormat.test(username) || !/^[A-Z2-7]{32}$/.test(secret) || !/^[A-F0-9]{64}$/i.test(certificate)) {
    throw new Error('Проверьте параметры подтверждения администратора.');
  }
  return scopedRef(Buffer.from(secret, 'ascii'), 'approved-admin-v1', username + ':' + certificate.toUpperCase());
}

export function existingApproval(db, key, username, certificate) {
  const ref = adminLookup(key, username);
  const admin = db.prepare('SELECT otp_ciphertext FROM admins WHERE username = ?').get(ref);
  if (!admin) throw new Error('Администратор не найден.');
  return enrollmentApproval(username, unseal(admin.otp_ciphertext, ref, key), certificate);
}

function matchesApproval(key, username, ref, ciphertext, approval) {
  if (!approval?.pin) return false;
  const expected = enrollmentApproval(username, unseal(ciphertext, ref, key), approval.certificate);
  return timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(approval.pin, 'hex'));
}

function matchesEnrollment(key, row, approval) {
  if (!row || !approval?.pin) return false;
  const name = unseal(row.identity_ciphertext, row.username, adminIdentityKey(key));
  return adminLookup(key, name) === row.username && matchesApproval(key, name, row.username, row.otp_ciphertext, approval);
}

function accountApproved(db, key, ref, approval) {
  const account = db.prepare('SELECT username, identity_ciphertext, otp_ciphertext FROM admins WHERE username = ?').get(ref);
  return matchesEnrollment(key, account, approval);
}

// Startup diagnostic. Production requests also check the specific account.
export function adminEnrollmentReady(db, key, approval) {
  if (!approval?.pin) return false;
  for (const row of db.prepare('SELECT username, identity_ciphertext, otp_ciphertext FROM admins').iterate()) {
    if (matchesEnrollment(key, row, approval)) return true;
  }
  return false;
}

export async function login(db, otpKey, sessionKey, ip, { username, password, code }, trafficKey = null, approval = null) {
  const ref = adminLookup(otpKey, username);
  const admin = db.prepare('SELECT password_salt, password_ciphertext, otp_ciphertext FROM admins WHERE username = ?').get(ref);
  if (!(await passwordMatches(otpKey, ref, admin, password))) return null;
  if (approval && !matchesApproval(otpKey, username, ref, admin.otp_ciphertext, approval)) return null;
  const recovery = trafficKey && recoveryFormat.test(code) ? { trafficKey, username } : null;
  if (!recovery && !otpFormat.test(code)) return null;
  const timestamp = Date.now();
  return transaction(db, () => {
    if (!consumeSecondFactor(db, otpKey, ref, admin, code, timestamp, recovery)) return null;
    const token = randomBytes(32).toString('base64url');
    db.prepare('DELETE FROM sessions WHERE idle_until <= ? OR username = ?').run(timestamp, ref);
    saveSession(db, sessionKey, { hash: hashToken(token), username: ref, ip, expiresAt: timestamp + sessionSeconds * 1000 });
    return token;
  });
}

// A comparison copy is used only for the policy. The KDF always gets the original string.
export function acceptablePassword(value, username) {
  if (typeof value !== 'string' || value.length > 128 || !value.isWellFormed() || [...value].length < 16) return false;
  const compact = text => text.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const candidate = compact(value);
  const account = compact(username);
  if (account.length >= 4 && candidate.includes(account)) return false;
  return !['тихаяформа', 'tihayaforma', 'tikhayaforma', 'carolparolorla'].some(word => candidate.includes(word));
}

export async function changeAdminPassword(db, key, signingKey, session, ip, { password, newPassword, code }, approval = null) {
  const ref = session.username;
  if (password === newPassword || !acceptablePassword(newPassword, readAdminName(db, key, ref))) return false;
  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(ref);
  if (!(await passwordMatches(key, ref, admin, password))) return false;
  const salt = randomBytes(16).toString('hex');
  const hash = (await derivePassword(newPassword, salt)).toString('hex');
  const protectedHash = seal(hash, passwordContext(ref, salt, admin.otp_ciphertext), passwordKey(key));
  return transaction(db, () => {
    if (activeSession(db, signingKey, session.hash, ip)?.username !== ref
        || (approval && !accountApproved(db, key, ref, approval))
        || !consumeSecondFactor(db, key, ref, admin, code, Date.now(), null)) return false;
    db.prepare('UPDATE admins SET password_salt = ?, password_ciphertext = ? WHERE username = ?').run(salt, protectedHash, ref);
    db.prepare('DELETE FROM sessions WHERE username = ?').run(ref);
    return true;
  });
}

export function readAdminName(db, key, ref) {
  const record = db.prepare('SELECT identity_ciphertext FROM admins WHERE username = ?').get(ref);
  return unseal(record.identity_ciphertext, ref, adminIdentityKey(key));
}

export function cookie(config, token) {
  return `${config.cookieName}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${token ? sessionSeconds : 0}${config.production ? '; Secure' : ''}`;
}

function readCookie(req, name) {
  const pairs = (req.headers.cookie ?? '').split(';').map(pair => pair.trim())
    .filter(pair => pair.startsWith(`${name}=`));
  return pairs.length === 1 ? pairs[0].slice(name.length + 1) : '';
}

const formSeconds = 3600;

function formCookieName(config, purpose) {
  return `${config.production ? '__Host-' : ''}forma_${purpose}_form`;
}

function liveFormCookie(req, name, now) {
  const value = readCookie(req, name);
  const match = /^(\d{10})\.[A-Za-z0-9_-]{43}$/.exec(value);
  const deadline = match ? Number(match[1]) : 0;
  return deadline > now && deadline <= now + formSeconds ? value : '';
}

function formToken(key, purpose, value, issuedAt) {
  return createHmac('sha256', key).update(`forma:form-csrf:v2:${purpose}:${value}:${issuedAt}`).digest('base64url');
}

export function issueFormToken(key, config, req, res, purpose) {
  const issuedAt = Date.now();
  const now = Math.floor(issuedAt / 1000);
  const name = formCookieName(config, purpose);
  let value = liveFormCookie(req, name, now);
  if (!value) {
    value = `${now + formSeconds}.${randomBytes(32).toString('base64url')}`;
    res.setHeader('Set-Cookie',
      `${name}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${formSeconds}${config.production ? '; Secure' : ''}`);
  }
  return `${issuedAt}.${formToken(key, purpose, value, issuedAt)}`;
}

export function formTokenMatches(key, config, req, purpose, now = Date.now()) {
  const value = liveFormCookie(req, formCookieName(config, purpose), Math.floor(now / 1000));
  const token = req.headers['x-csrf-token'];
  const match = typeof token === 'string' && /^(\d{13})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!value || !match) return false;
  const issuedAt = Number(match[1]);
  const age = now - issuedAt;
  return age >= 0 && age < formSeconds * 1000
    && csrfMatches({ csrf: formToken(key, purpose, value, issuedAt) }, match[2])
    && (purpose !== 'booking' || age >= 1500);
}

export function currentSession(db, key, config, req, ip, storageKey) {
  const token = readCookie(req, config.cookieName);
  if (!/^[\w-]{43}$/.test(token)) return null;
  const session = activeSession(db, key, hashToken(token), ip);
  if (session && config.production && !accountApproved(db, storageKey, session.username, config.adminApproval)) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.hash);
    return null;
  }
  return session ? { ...session, csrf: createHmac('sha256', token).update('forma:csrf').digest('base64url') } : null;
}

export function csrfMatches(session, value) {
  return typeof value === 'string' && /^[\w-]{43}$/.test(value)
    && timingSafeEqual(Buffer.from(session.csrf), Buffer.from(value));
}
