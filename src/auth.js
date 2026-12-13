import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Secret, TOTP } from 'otpauth';
import { privateFile, transaction } from './db.js';

const scryptAsync = promisify(scrypt);
const sessionSeconds = 30 * 60;
const passwordOptions = { N: 2 ** 17, r: 8, p: 1, maxmem: 160 * 1024 * 1024 };
const dummySalt = randomBytes(16).toString('hex');
const dummyHash = randomBytes(32);
export const usernameFormat = /^[a-z0-9][a-z0-9_-]{2,31}$/;

export function getOtpKey(config) {
  if (config.otpKey) return config.otpKey;
  const path = join(config.dataDir, 'otp.key');
  try { writeFileSync(path, randomBytes(32), { flag: 'wx', mode: 0o600 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  privateFile(path);
  const key = readFileSync(path);
  if (key.length !== 32) throw new Error('Повреждён локальный ключ двухфакторной аутентификации.');
  return key;
}

function seal(value, username, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(username));
  const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
}

function unseal(value, username, key) {
  const payload = Buffer.from(value, 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, payload.subarray(0, 12));
  decipher.setAAD(Buffer.from(username));
  decipher.setAuthTag(payload.subarray(12, 28));
  return Buffer.concat([decipher.update(payload.subarray(28)), decipher.final()]).toString('utf8');
}

function derivePassword(password, salt) {
  return scryptAsync(password, Buffer.from(salt, 'hex'), 32, passwordOptions);
}

export async function provisionAdmin(db, key, username, reset) {
  const password = randomBytes(24).toString('base64url');
  const salt = randomBytes(16).toString('hex');
  const hash = (await derivePassword(password, salt)).toString('hex');
  const otp = new TOTP({ issuer: 'Тихая форма', label: username, secret: new Secret({ size: 20 }) });
  const ciphertext = seal(otp.secret.base32, username, key);
  transaction(db, () => {
    if (!reset) {
      const { changes } = db.prepare('INSERT OR IGNORE INTO admins (username, password_salt, password_hash, otp_ciphertext) VALUES (?, ?, ?, ?)')
        .run(username, salt, hash, ciphertext);
      if (!changes) throw new Error('Такой администратор уже существует.');
    } else {
      const { changes } = db.prepare('UPDATE admins SET password_salt = ?, password_hash = ?, otp_ciphertext = ?, last_step = -1 WHERE username = ?')
        .run(salt, hash, ciphertext, username);
      if (!changes) throw new Error('Администратор не найден.');
      db.prepare('DELETE FROM sessions WHERE username = ?').run(username);
    }
  });
  return { password, otpSecret: otp.secret.base32 };
}

const hashToken = token => createHash('sha256').update(token).digest('hex');

export async function login(db, key, ip, { username, password, code }) {
  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
  const candidate = await derivePassword(password, admin?.password_salt ?? dummySalt);
  if (!timingSafeEqual(candidate, admin ? Buffer.from(admin.password_hash, 'hex') : dummyHash) || !admin) return null;
  const otp = new TOTP({ secret: Secret.fromBase32(unseal(admin.otp_ciphertext, username, key)) });
  const timestamp = Date.now();
  const delta = otp.validate({ token: code, window: 1, timestamp });
  if (delta === null) return null;
  const step = Math.floor(timestamp / (otp.period * 1000)) + delta;
  return transaction(db, () => {
    const consumed = db.prepare('UPDATE admins SET last_step = ? WHERE username = ? AND last_step < ? AND password_hash = ?')
      .run(step, username, step, admin.password_hash).changes;
    if (!consumed) return null;
    const token = randomBytes(32).toString('base64url');
    db.prepare('DELETE FROM sessions WHERE expires_at <= ? OR username = ?').run(timestamp, username);
    db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?)').run(hashToken(token), username, ip, timestamp + sessionSeconds * 1000);
    return token;
  });
}

export function cookie(config, token) {
  return `${config.cookieName}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${token ? sessionSeconds : 0}${config.production ? '; Secure' : ''}`;
}

export function currentSession(db, config, req, ip) {
  const pairs = (req.headers.cookie ?? '').split(';').map(pair => pair.trim())
    .filter(pair => pair.startsWith(`${config.cookieName}=`));
  if (pairs.length !== 1) return null;
  const token = pairs[0].slice(config.cookieName.length + 1);
  if (!/^[\w-]{43}$/.test(token)) return null;
  const hash = hashToken(token);
  const session = db.prepare('SELECT username FROM sessions WHERE token_hash = ? AND ip = ? AND expires_at > ?')
    .get(hash, ip, Date.now());
  return session ? { ...session, hash, csrf: createHmac('sha256', token).update('forma:csrf').digest('base64url') } : null;
}

export function csrfMatches(session, value) {
  return typeof value === 'string' && /^[\w-]{43}$/.test(value)
    && timingSafeEqual(Buffer.from(session.csrf), Buffer.from(value));
}
