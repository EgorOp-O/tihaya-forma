import { createHash, createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { Secret, TOTP } from 'otpauth';
import { assertPrivateLocation, resolveStoragePath } from './config.js';
import { activeSession, privateDir, privateFile, saveSession, transaction } from './db.js';
import { adminIdentityKey, adminLookup, passwordContext, passwordKey, readServiceCredential, seal, unseal } from './secrets.js';
import { windowsProtect } from './windows-secrets.js';

const scryptAsync = promisify(scrypt);
const sessionSeconds = 30 * 60;
const passwordOptions = { N: 2 ** 17, r: 8, p: 1, maxmem: 160 * 1024 * 1024 };
const dummySalt = randomBytes(16).toString('hex');
const dummyHash = randomBytes(32);
const loginWindow = 10 * 60 * 1000;
const maxAttempts = 6;
const dpapiHeader = Buffer.from('forma-dpapi-v1\n');
export const usernameFormat = /^[a-z0-9][a-z0-9_-]{2,31}$/;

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
  const stored = readFileSync(path);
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

export function getOtpKey(config) {
  if (config.otpKey) return config.otpKey;
  if (config.production) {
    validateStoragePath(config);
    let encoded;
    if (config.protectedCredentials) {
      encoded = readServiceCredential(config.otpKeyFile).toString('utf8');
    } else {
      const path = realpathSync(config.otpKeyFile);
      privateFile(path);
      encoded = readFileSync(path, 'utf8');
    }
    if (!/^[a-f0-9]{64}(?:\r?\n)?$/i.test(encoded)) throw new Error('В файле ключа ожидаются 64 hex-символа.');
    return Buffer.from(encoded.trim(), 'hex');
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

function derivePassword(password, salt) {
  return scryptAsync(password, Buffer.from(salt, 'hex'), 32, passwordOptions);
}

export async function provisionAdmin(db, key, username, reset) {
  const ref = adminLookup(key, username);
  const password = randomBytes(24).toString('base64url');
  const salt = randomBytes(16).toString('hex');
  const hash = (await derivePassword(password, salt)).toString('hex');
  const otp = new TOTP({ issuer: 'Тихая форма', label: username, secret: new Secret({ size: 20 }) });
  const ciphertext = seal(otp.secret.base32, ref, key);
  const verifier = seal(hash, passwordContext(ref, salt, ciphertext), passwordKey(key));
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
      db.exec('DELETE FROM login_attempts');
    }
  });
  return { password, otpSecret: otp.secret.base32 };
}

const hashToken = token => createHash('sha256').update(token).digest('hex');

export function reserveLoginAttempt(db, now = Date.now()) {
  return transaction(db, () => {
    const state = db.prepare('SELECT window_end, attempts FROM login_attempts WHERE id = 1').get();
    if (!state || state.window_end <= now) {
      db.prepare(`INSERT INTO login_attempts VALUES (1, ?, 1)
        ON CONFLICT(id) DO UPDATE SET window_end = excluded.window_end, attempts = 1`).run(now + loginWindow);
      return 0;
    }
    if (state.attempts >= maxAttempts) return Math.ceil((state.window_end - now) / 1000);
    db.exec('UPDATE login_attempts SET attempts = attempts + 1 WHERE id = 1');
    return 0;
  });
}

export async function login(db, otpKey, sessionKey, ip, { username, password, code }) {
  const ref = adminLookup(otpKey, username);
  const admin = db.prepare('SELECT password_salt, password_ciphertext, otp_ciphertext FROM admins WHERE username = ?').get(ref);
  const candidate = await derivePassword(password, admin?.password_salt ?? dummySalt);
  const expected = admin ? Buffer.from(unseal(admin.password_ciphertext,
    passwordContext(ref, admin.password_salt, admin.otp_ciphertext), passwordKey(otpKey)), 'hex') : dummyHash;
  if (expected.length !== candidate.length || !timingSafeEqual(candidate, expected) || !admin) return null;
  const otp = new TOTP({ secret: Secret.fromBase32(unseal(admin.otp_ciphertext, ref, otpKey)) });
  const timestamp = Date.now();
  const delta = otp.validate({ token: code, window: 1, timestamp });
  if (delta === null) return null;
  const step = Math.floor(timestamp / (otp.period * 1000)) + delta;
  return transaction(db, () => {
    const consumed = db.prepare('UPDATE admins SET last_step = ? WHERE username = ? AND last_step < ? AND password_ciphertext = ?')
      .run(step, ref, step, admin.password_ciphertext).changes;
    if (!consumed) return null;
    const token = randomBytes(32).toString('base64url');
    db.prepare('DELETE FROM sessions WHERE idle_until <= ? OR username = ?').run(timestamp, ref);
    saveSession(db, sessionKey, { hash: hashToken(token), username: ref, ip, expiresAt: timestamp + sessionSeconds * 1000 });
    db.exec('DELETE FROM login_attempts');
    return token;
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

function formToken(key, purpose, value) {
  return createHmac('sha256', key).update(`forma:form-csrf:${purpose}:${value}`).digest('base64url');
}

export function issueFormToken(key, config, req, res, purpose) {
  const now = Math.floor(Date.now() / 1000);
  const name = formCookieName(config, purpose);
  let value = liveFormCookie(req, name, now);
  if (!value) {
    value = `${now + formSeconds}.${randomBytes(32).toString('base64url')}`;
    res.setHeader('Set-Cookie',
      `${name}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${formSeconds}${config.production ? '; Secure' : ''}`);
  }
  return formToken(key, purpose, value);
}

export function formTokenMatches(key, config, req, purpose) {
  const value = liveFormCookie(req, formCookieName(config, purpose), Math.floor(Date.now() / 1000));
  return Boolean(value) && csrfMatches({ csrf: formToken(key, purpose, value) }, req.headers['x-csrf-token']);
}

export function currentSession(db, key, config, req, ip) {
  const token = readCookie(req, config.cookieName);
  if (!/^[\w-]{43}$/.test(token)) return null;
  const session = activeSession(db, key, hashToken(token), ip);
  return session ? { ...session, csrf: createHmac('sha256', token).update('forma:csrf').digest('base64url') } : null;
}

export function csrfMatches(session, value) {
  return typeof value === 'string' && /^[\w-]{43}$/.test(value)
    && timingSafeEqual(Buffer.from(session.csrf), Buffer.from(value));
}
