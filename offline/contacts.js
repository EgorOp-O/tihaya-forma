import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { compactDecrypt } from 'jose';
import { fingerprint } from '../src/contacts.js';

export function generateRecipient() {
  const passphrase = randomBytes(32).toString('base64url');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase },
  });
  return { publicKey, privateKey, passphrase, id: fingerprint(createPublicKey(publicKey)) };
}

export async function decryptContact(envelope, expectedId, pem, passphrase) {
  if (!/^[a-f0-9]{16}$/.test(expectedId) || !pem.startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----')
    || !/^[A-Za-z0-9_-]{43}$/.test(passphrase) || envelope.length > 12288) throw new Error('Проверьте входные данные.');
  const key = createPrivateKey({ key: pem, passphrase });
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
