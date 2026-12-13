import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname } from 'node:path';

export function readServiceCredential(path) {
  const resolved = realpathSync(path);
  const info = lstatSync(path);
  const mode = info.mode & 0o777;
  // The system manager may grant the service user read access through a named ACL.
  if (dirname(dirname(resolved)) !== '/run/credentials' || !info.isFile() || info.nlink !== 1
    || ![0, process.geteuid?.()].includes(info.uid) || ![0o400, 0o440].includes(mode)) {
    throw new Error('Проверьте каталог и права учётных данных systemd.');
  }
  return readFileSync(resolved);
}

export function bookingKey(masterKey) {
  return Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:booking-contacts:v1', 32));
}

export function sessionKey(masterKey) {
  return Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:admin-session:v1', 32));
}

export function adminLookup(masterKey, username) {
  const key = Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:admin-lookup:v1', 32));
  return createHmac('sha256', key).update(username).digest('hex');
}

export function adminIdentityKey(masterKey) {
  return Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:admin-name:v1', 32));
}

export function passwordKey(masterKey) {
  return Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:password-verifier:v1', 32));
}

export function passwordContext(ref, salt, otpCiphertext) {
  return JSON.stringify(['password', ref, salt, otpCiphertext]);
}

export function peerRef(key, ip) {
  return createHmac('sha256', key).update('forma:peer:').update(ip).digest('hex');
}

export function keyId(key) {
  return createHash('sha256').update('forma:key-id:v1:').update(key).digest('hex').slice(0, 32);
}

export function scopedRef(key, scope, value) {
  return createHmac('sha256', key).update(scope).update('\0').update(value).digest('hex');
}

export function sessionTag(key, { hash, username, ip, expiresAt, idleUntil }) {
  return createHmac('sha256', key).update(JSON.stringify([hash, username, ip, expiresAt, idleUntil])).digest();
}

export function validSessionTag(key, session) {
  return session.tag instanceof Uint8Array && session.tag.byteLength === 32
    && timingSafeEqual(sessionTag(key, session), session.tag);
}

export function seal(value, context, key) {
  const header = 'v1.' + keyId(key);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(JSON.stringify([header, context])));
  const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return header + '.' + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
}

export function unseal(value, context, key) {
  const fields = value.split('.');
  let encoded = value;
  let aad = context;
  if (fields.length !== 1) {
    if (fields.length !== 3 || fields[0] !== 'v1' || fields[1] !== keyId(key)) throw new Error('Invalid sealed key ID');
    encoded = fields[2];
    aad = JSON.stringify([fields.slice(0, 2).join('.'), context]);
  }
  const payload = Buffer.from(encoded, 'base64url');
  if (payload.length < 28 || payload.toString('base64url') !== encoded) throw new Error('Invalid sealed data');
  const decipher = createDecipheriv('aes-256-gcm', key, payload.subarray(0, 12));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(payload.subarray(12, 28));
  return Buffer.concat([decipher.update(payload.subarray(28)), decipher.final()]).toString('utf8');
}
