import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { armor, Decrypter, Encrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { compactDecrypt } from 'jose';
import { ageArmorHeader, ageFingerprint, encryptForRecipient, fingerprint } from '../src/contacts.js';

// Verify the actual encryption and decryption paths without reading a booking.
export async function checkContactKey(recipient, privateKey, passphrase) {
  const id = randomBytes(8).toString('hex');
  const expected = randomBytes(32).toString('hex');
  try {
    const envelope = await encryptForRecipient(recipient, {
      id, name: 'Test', email: 'check@example.invalid', comment: expected,
    });
    const contact = await decryptContact(envelope, id, privateKey, passphrase);
    if (contact.comment !== expected) throw new Error();
  } catch {
    throw new Error('Проверка не пройдена. Сверьте пару ключей и код открытия.');
  }
}

export function generateRecipient() {
  const passphrase = randomBytes(32).toString('base64url');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase },
  });
  return { publicKey, privateKey, passphrase, id: fingerprint(createPublicKey(publicKey)) };
}

export async function generateHybridRecipient() {
  const identity = await generateHybridIdentity();
  const publicKey = await identityToRecipient(identity);
  const passphrase = randomBytes(32).toString('base64url');
  const encrypter = new Encrypter();
  encrypter.setPassphrase(passphrase);
  const privateKey = armor.encode(await encrypter.encrypt(identity + '\n'));
  return { publicKey, privateKey, passphrase, id: ageFingerprint(publicKey) };
}

async function openHybridContact(envelope, expectedId, privateKey, passphrase, legacyKey) {
  if (!privateKey.startsWith(ageArmorHeader)) throw new Error('Нужен защищённый ключ age.');
  const keyFile = new Decrypter();
  keyFile.addPassphrase(passphrase);
  const secret = await keyFile.decrypt(armor.decode(privateKey));
  const decrypter = new Decrypter();
  try {
    const identity = new TextDecoder('utf-8', { fatal: true }).decode(secret).trim();
    if (!identity.startsWith('AGE-SECRET-KEY-PQ-1')) throw new Error('Нужен гибридный ключ age.');
    decrypter.addIdentity(identity);
  } finally {
    secret.fill(0);
  }
  const plaintext = await decrypter.decrypt(armor.decode(envelope));
  try {
    const { id, name, email, comment, legacyJwe } = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    if (id === expectedId && typeof legacyJwe === 'string') {
      if (!legacyKey || legacyJwe.startsWith(ageArmorHeader)) throw new Error('Нужен исходный ключ JWE.');
      const previous = await legacyKey();
      return decryptContact(legacyJwe, id, previous.privateKey, previous.passphrase);
    }
    if (id !== expectedId || ![name, email, comment].every(value => typeof value === 'string')) {
      throw new Error('Файл не соответствует заявке или содержит некорректные данные.');
    }
    return { name, email, comment };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptContact(envelope, expectedId, privateKey, passphrase, legacyKey) {
  if (!/^[a-f0-9]{16}$/.test(expectedId) || !/^[A-Za-z0-9_-]{43}$/.test(passphrase) || envelope.length > 12288) {
    throw new Error('Проверьте входные данные.');
  }
  if (envelope.startsWith(ageArmorHeader)) return openHybridContact(envelope, expectedId, privateKey, passphrase, legacyKey);
  if (!privateKey.startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----')) throw new Error('Нужен защищённый ключ PEM.');
  const key = createPrivateKey({ key: privateKey, passphrase });
  const { plaintext, protectedHeader: header } = await compactDecrypt(envelope, key, {
    keyManagementAlgorithms: ['RSA-OAEP-256'], contentEncryptionAlgorithms: ['A256GCM'],
  });
  try {
    if (header.typ !== 'forma-contact-v1' || header.kid !== fingerprint(createPublicKey(key)) || header.booking !== expectedId) {
      throw new Error('Файл не соответствует заявке или ключу.');
    }
    const { name, email, comment } = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    if (![name, email, comment].every(value => typeof value === 'string')) throw new Error('Некорректный формат.');
    return { name, email, comment };
  } finally {
    plaintext.fill(0);
  }
}
