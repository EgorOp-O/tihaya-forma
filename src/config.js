import { realpathSync } from 'node:fs';
import { isIP } from 'node:net';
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

export function requireUnprivileged(config, uid = process.geteuid?.()) {
  if (config.production && uid === 0) {
    throw new Error('Запускайте приложение и команды управления в production под непривилегированной учётной записью.');
  }
}

export function loadConfig(env = process.env) {
  const mode = env.APP_MODE ?? 'local';
  if (!['local', 'production'].includes(mode)) throw new Error('Проверьте APP_MODE.');
  const production = mode === 'production';
  const rawOrigin = env.APP_ORIGIN ?? (production ? '' : 'http://127.0.0.1:3000');
  const origin = URL.parse(rawOrigin);
  if (!origin || rawOrigin !== origin.origin || (production
    ? origin.protocol !== 'https:'
    : origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1')) {
    throw new Error('Проверьте APP_ORIGIN. Нужен канонический адрес без пути.');
  }

  const adminIp = production ? canonicalIp(env.ADMIN_IP) : '127.0.0.1';
  if (production && (!adminIp || adminIp === '::' || adminIp === '::1'
    || adminIp === '0.0.0.0' || adminIp.startsWith('127.'))) {
    throw new Error('В production укажите один точный IP администратора в ADMIN_IP.');
  }
  if (!production && env.ADMIN_IP && canonicalIp(env.ADMIN_IP) !== adminIp) {
    throw new Error('Для внешнего IP нужны APP_MODE=production и HTTPS.');
  }
  const bind = production ? (env.APP_BIND ?? '0.0.0.0') : '127.0.0.1';
  if (!isIP(bind)) throw new Error('Укажите IP-адрес в APP_BIND.');

  const root = platform() === 'win32' ? env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local')
    : env.XDG_DATA_HOME || join(homedir(), '.local', 'share');
  if (env.APP_DATA_DIR && !isAbsolute(env.APP_DATA_DIR)) {
    throw new Error('APP_DATA_DIR должен быть абсолютным путём.');
  }
  const dataDir = resolve(env.APP_DATA_DIR || join(root, 'TihayaForma', mode));
  assertPrivateLocation(dataDir);
  const adminCa = production ? env.ADMIN_TLS_CA_FILE : null;
  const adminCertFingerprint = production ? env.ADMIN_TLS_CERT_SHA256?.toUpperCase() : null;
  if (production) {
    if (!adminCa || !isAbsolute(adminCa) || !/^[A-F0-9]{64}$/.test(adminCertFingerprint ?? '')) {
      throw new Error('Для клиентского TLS админки нужны абсолютный ADMIN_TLS_CA_FILE и ADMIN_TLS_CERT_SHA256 (64 hex-символа).');
    }
    assertPrivateLocation(adminCa);
  }
  const contactsPublicFile = env.CONTACTS_PUBLIC_KEY_FILE || null;
  const contactsFingerprint = env.CONTACTS_PUBLIC_KEY_SHA256?.toLowerCase();
  if (production || contactsPublicFile || contactsFingerprint) {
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
    if (!env.TLS_CERT_FILE || !tlsKey) {
      throw new Error('Для production нужны TLS_CERT_FILE и TLS_KEY_FILE.');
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
  return Object.freeze({ production, origin, adminIp, adminCa, adminCertFingerprint, bind, dataDir,
    port: Number(origin.port || (production ? 443 : 80)),
    tlsCert: env.TLS_CERT_FILE, tlsKey, protectedCredentials, contactsPublicFile, contactsFingerprint,
    otpKeyFile: production ? otpKeyFile : null,
    otpKey: production && !protectedCredentials && env.OTP_ENCRYPTION_KEY ? Buffer.from(env.OTP_ENCRYPTION_KEY, 'hex') : null,
    cookieName: production ? '__Host-forma_session' : 'forma_session' });
}
