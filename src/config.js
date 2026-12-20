import { readFileSync, realpathSync, statSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { homedir, platform } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const project = realpathSync(fileURLToPath(new URL('../', import.meta.url)));

export function resolveStoragePath(path) {
  try { return realpathSync(path); }
  catch (error) {
    const parent = dirname(path);
    if (error.code !== 'ENOENT' || parent === path) throw error;
    return join(resolveStoragePath(parent), basename(path));
  }
}

export function assertPrivateLocation(path) {
  const fromProject = relative(project, resolveStoragePath(path));
  if (!fromProject || (!isAbsolute(fromProject) && fromProject !== '..' && !fromProject.startsWith(`..${sep}`))) {
    throw new Error('Приватные файлы и каталог данных должны находиться вне репозитория.');
  }
}

export function canonicalIp(value) {
  if (typeof value !== 'string' || value.includes('%')) return null;
  if (isIP(value) === 4) return value;
  if (isIP(value) !== 6) return null;
  const address = new URL(`http://[${value}]`).hostname.slice(1, -1);
  const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(address);
  if (!mapped) return address;
  const high = Number.parseInt(mapped[1], 16);
  const low = Number.parseInt(mapped[2], 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

function ipList(value, label) {
  const block = new BlockList();
  for (const entry of (value ?? '').split(',')) {
    const [address, bits, extra] = entry.trim().split('/');
    const ip = canonicalIp(address);
    if (!ip || extra !== undefined || ['0.0.0.0', '::'].includes(ip)) throw new Error('Проверьте ' + label);
    const family = ip.includes(':') ? 'ipv6' : 'ipv4';
    if (bits === undefined) block.addAddress(ip, family);
    else {
      if (isIP(address) !== isIP(ip) || !/^[1-9][0-9]{0,2}$/.test(bits)) throw new Error('Проверьте CIDR в ' + label);
      block.addSubnet(ip, Number(bits), family);
    }
  }
  return ip => Boolean(ip && block.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4'));
}

function bounded(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  if (!/^\d+$/.test(raw) || +raw < min || +raw > max) throw new Error('Проверьте ' + name);
  return Number(raw);
}

export function requireUnprivileged(config, uid = process.geteuid?.()) {
  if (config.production && uid === 0) {
    throw new Error('Запускайте приложение и команды управления в production под непривилегированной учётной записью.');
  }
}

export function loadConfig(env = process.env) {
  const mode = env.APP_MODE ?? 'local';
  if (!['local', 'production'].includes(mode)) throw new Error('Проверьте APP_MODE.');
  const production = mode === 'production';
  const verixSdkEnabled = env.VERIX_SDK_ENABLED === '1';
  if ((env.VERIX_SDK_ENABLED !== undefined && !['0', '1'].includes(env.VERIX_SDK_ENABLED))
      || (verixSdkEnabled && !production)) {
    throw new Error('VERIX_SDK_ENABLED требует production и значение 0 или 1.');
  }
  const rawOrigin = env.APP_ORIGIN ?? (production ? '' : 'http://127.0.0.1:3000');
  const origin = URL.parse(rawOrigin);
  if (!origin || rawOrigin !== origin.origin || (production
    ? origin.protocol !== 'https:'
    : origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1')) {
    throw new Error('Проверьте APP_ORIGIN. Нужен канонический адрес без пути.');
  }

  const adminIp = production ? canonicalIp(env.ADMIN_IP) : '127.0.0.1';
  const adminAddressAllowed = ipList(production ? env.ADMIN_IP : adminIp, 'ADMIN_IP');
  if (!production && env.ADMIN_IP && canonicalIp(env.ADMIN_IP) !== adminIp) {
    throw new Error('Для внешнего IP нужны APP_MODE=production и HTTPS.');
  }
  const bind = production ? (env.APP_BIND ?? '0.0.0.0') : '127.0.0.1';
  if (!isIP(bind)) throw new Error('Укажите IP-адрес в APP_BIND.');
  const catalogOrigins = new Set((env.CATALOG_CORS_ORIGINS ?? '').split(',').map(value => value.trim()).filter(Boolean));
  for (const value of catalogOrigins) {
    const url = URL.parse(value);
    if (!url || url.origin !== value || (url.protocol !== 'https:' && (production || url.protocol !== 'http:'))) {
      throw new Error('CATALOG_CORS_ORIGINS должен содержать точные адреса сайтов без пути. В production нужен HTTPS.');
    }
  }
  const trustProxy = env.TRUST_PROXY === '1';
  if (trustProxy && !production) throw new Error('TRUST_PROXY требует production.');
  if (!trustProxy && production && (adminAddressAllowed('127.0.0.1') || adminAddressAllowed('::1'))) {
    throw new Error('Проверьте ADMIN_IP для production.');
  }
  const trustedProxy = trustProxy ? ipList(env.TRUSTED_PROXY_IP, 'TRUSTED_PROXY_IP') : () => false;

  const root = platform() === 'win32' ? env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local')
    : env.XDG_DATA_HOME || join(homedir(), '.local', 'share');
  if (env.APP_DATA_DIR && !isAbsolute(env.APP_DATA_DIR)) {
    throw new Error('APP_DATA_DIR должен быть абсолютным путём.');
  }
  const base = resolve(env.APP_DATA_DIR || join(root, 'TihayaForma', mode));
  const dataDir = env.APP_STORAGE_SLOT === undefined ? base : privateSlot(base, env.APP_STORAGE_SLOT);
  assertPrivateLocation(dataDir);
  if (env.APP_LUKS_UUID !== undefined) requireEncryptedVolume(dataDir, env.APP_LUKS_UUID);
  const adminCa = production ? env.ADMIN_TLS_CA_FILE : null;
  const adminCertFingerprint = production ? env.ADMIN_TLS_CERT_SHA256?.toUpperCase() : null;
  if (production) {
    if (!adminCa || !isAbsolute(adminCa) || !/^[A-F0-9]{64}$/.test(adminCertFingerprint ?? '')) {
      throw new Error('Для клиентского TLS админки нужны абсолютный ADMIN_TLS_CA_FILE и ADMIN_TLS_CERT_SHA256 (64 hex-символа).');
    }
    assertPrivateLocation(adminCa);
  }
  const adminApproval = production ? Object.freeze({
    certificate: adminCertFingerprint, pin: env.ADMIN_ENROLLMENT_PIN || null,
  }) : null;
  if (adminApproval?.pin && !/^[a-f0-9]{64}$/i.test(adminApproval.pin)) {
    throw new Error('Проверьте ADMIN_ENROLLMENT_PIN.');
  }
  const contactsPublicFile = env.CONTACTS_PUBLIC_KEY_FILE || null;
  const contactsFingerprint = env.CONTACTS_PUBLIC_KEY_SHA256?.toLowerCase();
  const contactsRequirePq = bounded(env, 'CONTACTS_REQUIRE_PQ', 0, 0, 1) === 1;
  if (production || contactsRequirePq || contactsPublicFile || contactsFingerprint) {
    if (!contactsPublicFile || !isAbsolute(contactsPublicFile) || !/^[a-f0-9]{64}$/.test(contactsFingerprint ?? '')) {
      throw new Error('Для защиты контактов укажите абсолютный CONTACTS_PUBLIC_KEY_FILE и CONTACTS_PUBLIC_KEY_SHA256.');
    }
    assertPrivateLocation(contactsPublicFile);
  }
  const protectedCredentials = production && env.REQUIRE_PROTECTED_CREDENTIALS === '1';
  if (protectedCredentials && (!env.CREDENTIALS_DIRECTORY || !isAbsolute(env.CREDENTIALS_DIRECTORY))) {
    throw new Error('Не найден каталог расшифрованных учётных данных systemd.');
  }
  const otpKeyFile = protectedCredentials ? join(env.CREDENTIALS_DIRECTORY, 'storage.key') : env.OTP_ENCRYPTION_KEY_FILE;
  const tlsKey = protectedCredentials ? join(env.CREDENTIALS_DIRECTORY, 'tls.key') : env.TLS_KEY_FILE;
  if (production) {
    if (!env.TLS_CERT_FILE || !tlsKey || !isAbsolute(env.TLS_CERT_FILE) || !isAbsolute(tlsKey)) {
      throw new Error('Для production нужны абсолютные TLS_CERT_FILE и TLS_KEY_FILE.');
    }
    if (otpKeyFile) {
      if ((!protectedCredentials && env.OTP_ENCRYPTION_KEY) || !isAbsolute(otpKeyFile)) {
        throw new Error('Укажите только абсолютный путь OTP_ENCRYPTION_KEY_FILE или только OTP_ENCRYPTION_KEY.');
      }
      assertPrivateLocation(otpKeyFile);
    } else if (!/^[a-f0-9]{64}$/i.test(env.OTP_ENCRYPTION_KEY ?? '')) {
      throw new Error('Укажите OTP_ENCRYPTION_KEY_FILE или OTP_ENCRYPTION_KEY (64 hex-символа).');
    }
  }
  const securityContact = env.SECURITY_CONTACT || 'https://github.com/EgorOp-O/tihaya-forma/security/policy';
  const contactUrl = URL.parse(securityContact);
  if (!contactUrl || !['https:', 'mailto:'].includes(contactUrl.protocol) || /[\s\p{Cc}]/u.test(securityContact)) {
    throw new Error('Проверьте SECURITY_CONTACT.');
  }
  const port = bounded(env, 'APP_PORT', Number(origin.port || (production ? 443 : 80)), 1, 65535);
  const adminPort = production ? bounded(env, 'ADMIN_PORT', 9443, 1024, 65535) : null;
  const adminOrigin = production ? URL.parse(env.ADMIN_ORIGIN || `https://127.0.0.1:${adminPort}`) : null;
  if (production && (adminPort === port || !adminOrigin || adminOrigin.protocol !== 'https:'
    || !['localhost', '127.0.0.1'].includes(adminOrigin.hostname) || Number(adminOrigin.port) !== adminPort
    || (env.ADMIN_ORIGIN && env.ADMIN_ORIGIN !== adminOrigin.origin))) {
    throw new Error('Укажите отдельный локальный HTTPS-адрес ADMIN_ORIGIN с портом ADMIN_PORT.');
  }
  const adminTlsCert = env.ADMIN_TLS_CERT_FILE || env.TLS_CERT_FILE;
  const adminTlsKey = env.ADMIN_TLS_CERT_FILE
    ? (protectedCredentials ? join(env.CREDENTIALS_DIRECTORY, 'admin-tls.key') : env.ADMIN_TLS_KEY_FILE)
    : tlsKey;
  if (production && (!isAbsolute(adminTlsCert ?? '') || !isAbsolute(adminTlsKey ?? ''))) {
    throw new Error('Укажите абсолютные пути TLS для закрытого входа.');
  }
  if (production) {
    for (const file of new Set([env.TLS_CERT_FILE, tlsKey, adminTlsCert, adminTlsKey])) assertPrivateLocation(file);
  }
  return Object.freeze({ production, origin, adminOrigin, adminPort, adminIp, adminApproval, adminAddressAllowed, trustedProxy, adminCa, adminCertFingerprint, bind, dataDir,
    securityContact, hstsPreload: env.HSTS_PRELOAD === '1', catalogOrigins, verixSdkEnabled,
    port, adminTlsCert, adminTlsKey,
    peerConnections: bounded(env, 'PEER_CONNECTIONS', 64, 8, 512),
    maxConnections: bounded(env, 'MAX_CONNECTIONS', 512, 64, 2048),
    tlsCert: env.TLS_CERT_FILE, tlsKey, protectedCredentials, contactsPublicFile, contactsFingerprint, contactsRequirePq,
    otpKeyFile: production ? otpKeyFile : null,
    otpKey: production && !protectedCredentials && env.OTP_ENCRYPTION_KEY ? Buffer.from(env.OTP_ENCRYPTION_KEY, 'hex') : null,
    cookieName: production ? '__Host-forma_session' : 'forma_session' });
}

// Direct filesystem on a cryptsetup LUKS2 mapping. No fallback to the host filesystem.
export function verifyVolumeId(uuid, mapping) {
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(uuid)
      || !mapping.startsWith('CRYPT-LUKS2-' + uuid.replaceAll('-', '').toLowerCase() + '-')) {
    throw new Error('Проверьте идентификатор зашифрованного тома LUKS2.');
  }
}

function requireEncryptedVolume(directory, uuid) {
  try {
    if (platform() !== 'linux' || realpathSync(directory) !== directory) throw new Error();
    const { dev } = statSync(directory, { bigint: true });
    // Linux dev_t encoding (gnu_dev_major / gnu_dev_minor).
    const major = ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & 0xfffff000n);
    const minor = (dev & 0xffn) | ((dev >> 12n) & 0xffffff00n);
    const mapping = readFileSync(`/sys/dev/block/${major}:${minor}/dm/uuid`, 'utf8').trim();
    verifyVolumeId(uuid, mapping);
    const db = statSync(join(directory, 'studio.sqlite'), { bigint: true });
    if (db.dev !== dev || !db.isFile() || !db.size) throw new Error();
  } catch {
    throw new Error('Ожидаемая база на томе LUKS2 недоступна. Запуск остановлен.');
  }
}

// A slot is selected outside the repository. Never initialize an empty replacement.
function privateSlot(base, slot) {
  if (!/^[a-f0-9]{64}$/.test(slot)) throw new Error('Проверьте APP_STORAGE_SLOT.');
  const directory = join(base, slot.slice(0, 32), slot.slice(32));
  try {
    const file = join(directory, 'studio.sqlite');
    if (realpathSync(file) !== file) throw new Error();
    const info = statSync(file);
    if (!info.isFile() || !info.size || info.nlink !== 1) throw new Error();
    return directory;
  } catch {
    throw new Error('Закрытое хранилище недоступно. Запуск остановлен.');
  }
}
