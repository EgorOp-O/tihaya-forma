import { createPrivateKey, X509Certificate } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { isIP } from 'node:net';
import { assertPrivateLocation } from './config.js';
import { privateFile } from './db.js';
import { readServiceCredential } from './secrets.js';

const ciphers = [
  'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_GCM_SHA256',
  'ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305', 'ECDHE-RSA-CHACHA20-POLY1305',
].join(':');

export function loadTls(config, now = Date.now(), admin = false) {
  const tlsKey = admin ? config.adminTlsKey : config.tlsKey;
  let key;
  if (config.protectedCredentials) {
    key = readServiceCredential(tlsKey);
  } else {
    const keyPath = realpathSync(tlsKey);
    assertPrivateLocation(keyPath);
    privateFile(keyPath);
    key = readFileSync(keyPath);
  }
  const cert = readFileSync(admin ? config.adminTlsCert : config.tlsCert);
  const leaf = new X509Certificate(cert);
  if (!(leaf.validFromDate.getTime() <= now && now < leaf.validToDate.getTime())) {
    throw new Error('Проверьте срок действия TLS-сертификата и системное время.');
  }
  const host = (admin ? config.adminOrigin : config.origin).hostname.replace(/^\[|\]$/g, '');
  const matches = isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host, { subject: 'never', partialWildcards: false });
  if (!matches) throw new Error(admin ? 'TLS-сертификат не соответствует ADMIN_ORIGIN.' : 'TLS-сертификат не соответствует APP_ORIGIN.');
  if (!leaf.checkPrivateKey(createPrivateKey(key))) throw new Error('TLS-ключ не соответствует сертификату.');
  const options = { cert, key, minVersion: admin ? 'TLSv1.3' : 'TLSv1.2', ciphers };
  if (admin) {
    assertPrivateLocation(config.adminCa);
    const ca = readFileSync(config.adminCa);
    if (!new X509Certificate(ca).ca) throw new Error('Для ADMIN_TLS_CA_FILE нужен сертификат центра сертификации.');
    Object.assign(options, { ca, requestCert: true, rejectUnauthorized: true });
  }
  return options;
}

export function adminClientAllowed(config, socket, now = Date.now()) {
  if (!socket.authorized) return false;
  return certificateMatches(socket.getPeerX509Certificate(), config.adminCertFingerprint, now);
}

function certificateMatches(cert, fingerprint, now) {
  return Boolean(fingerprint && cert && cert.fingerprint256.replaceAll(':', '') === fingerprint
    && cert.validFromDate.getTime() <= now && now < cert.validToDate.getTime());
}
