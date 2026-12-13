import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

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

export function sessionTag(key, { hash, username, ip, expiresAt, idleUntil }) {
  return createHmac('sha256', key).update(JSON.stringify([hash, username, ip, expiresAt, idleUntil])).digest();
}

export function validSessionTag(key, session) {
  return session.tag instanceof Uint8Array && session.tag.byteLength === 32
    && timingSafeEqual(sessionTag(key, session), session.tag);
}

export function seal(value, context, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context));
  const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
}

export function unseal(value, context, key) {
  const payload = Buffer.from(value, 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, payload.subarray(0, 12));
  decipher.setAAD(Buffer.from(context));
  decipher.setAuthTag(payload.subarray(12, 28));
  return Buffer.concat([decipher.update(payload.subarray(28)), decipher.final()]).toString('utf8');
}
