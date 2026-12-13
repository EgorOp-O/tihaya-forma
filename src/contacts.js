import { createHash, createHmac, createPublicKey, hkdfSync, timingSafeEqual } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { CompactEncrypt } from 'jose';
import { assertPrivateLocation } from './config.js';
import { bookingKey, seal, unseal } from './secrets.js';

export function fingerprint(publicKey) {
  return createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
}

export function loadRecipient(config) {
  const path = config.contactsPublicFile;
  if (!path && !config.production) return null;
  assertPrivateLocation(path);
  const info = lstatSync(path);
  if (!info.isFile() || info.size > 4096) throw new Error('Проверьте файл открытого ключа для заявок.');
  const pem = readFileSync(path, 'ascii').trim();
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----$/.test(pem)) {
    throw new Error('Нужен только открытый ключ для заявок в формате SPKI PEM.');
  }
  const key = createPublicKey(pem);
  const id = fingerprint(key);
  if (key.asymmetricKeyType !== 'rsa' || ![3072, 4096].includes(key.asymmetricKeyDetails.modulusLength)
    || key.asymmetricKeyDetails.publicExponent !== 65537n || id !== config.contactsFingerprint) {
    throw new Error('Проверьте параметры RSA и отпечаток открытого ключа для заявок.');
  }
  return { key, id };
}

export function contactVault(masterKey, recipient) {
  const tagKey = Buffer.from(hkdfSync('sha256', masterKey, '', 'tihaya-forma:booking-integrity:v1', 32));
  return { key: bookingKey(masterKey), tagKey, recipient };
}

export function bookingTag(vault, row) {
  return createHmac('sha256', vault.tagKey).update(JSON.stringify([
    row.id, row.workshop, row.guests, row.status, row.version, row.created_at, row.contact_ciphertext,
  ])).digest();
}

export function verifyBooking(vault, row) {
  if (!(row.integrity_tag instanceof Uint8Array) || row.integrity_tag.length !== 32
    || !timingSafeEqual(bookingTag(vault, row), row.integrity_tag)) {
    throw new Error('Не удалось подтвердить целостность заявки.');
  }
}

function context(id, recipient) {
  return recipient ? 'booking:jwe:v1:' + recipient.id + ':' + id : 'booking:' + id;
}

export async function encryptForRecipient(recipient, { id, name, email, comment }) {
  const plaintext = Buffer.from(JSON.stringify({ name, email, comment }));
  try {
    return await new CompactEncrypt(plaintext)
      .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM', typ: 'forma-contact-v1', kid: recipient.id, booking: id })
      .encrypt(recipient.key);
  } finally {
    plaintext.fill(0);
  }
}

export function storeContact(vault, { id, name, email, comment, envelope }) {
  const value = vault.recipient ? envelope : JSON.stringify({ name, email, comment });
  if (typeof value !== 'string' || value.length === 0) throw new Error('Нет защищённых контактов.');
  return seal(value, context(id, vault.recipient), vault.key);
}

export function readContact(vault, row) {
  verifyBooking(vault, row);
  const value = unseal(row.contact_ciphertext, context(row.id, vault.recipient), vault.key);
  if (vault.recipient) return { envelope: value };
  const { name, email, comment } = JSON.parse(value);
  return { name, email, comment };
}
