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

export function bookingTag(vault, row, legacy = false) {
  const fields = [
    row.id, row.workshop, row.guests, row.status, row.version, row.created_at, row.contact_ciphertext,
  ];
  if (!legacy) fields.push(row.recipient_id);
  return createHmac('sha256', vault.tagKey).update(JSON.stringify(fields)).digest();
}

export function verifyBooking(vault, row, legacy = false) {
  if (!(row.integrity_tag instanceof Uint8Array) || row.integrity_tag.length !== 32
    || !timingSafeEqual(bookingTag(vault, row, legacy), row.integrity_tag)) {
    throw new Error('Не удалось подтвердить целостность заявки.');
  }
}

export function contactContext(id, recipientId) {
  return recipientId ? 'booking:jwe:v1:' + recipientId + ':' + id : 'booking:' + id;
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
  return seal(value, contactContext(id, vault.recipient?.id), vault.key);
}

export function readContact(vault, row) {
  verifyBooking(vault, row);
  const value = unseal(row.contact_ciphertext, contactContext(row.id, row.recipient_id), vault.key);
  if (row.recipient_id) return { envelope: value };
  const { name, email, comment } = JSON.parse(value);
  return { name, email, comment };
}
