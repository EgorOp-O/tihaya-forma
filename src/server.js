import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { TextDecoder } from 'node:util';
import { canonicalIp, loadConfig, requireUnprivileged } from './config.js';
import { activeSession, changeStatus, insertPublicBooking, listBookings, listWorkshops, openDatabase, releaseContact, statuses } from './db.js';
import { loadRecipient } from './contacts.js';
import { cookie, csrfMatches, currentSession, formTokenMatches, getOtpKey, issueFormToken, login,
  readAdminName, reserveLoginAttempt, usernameFormat } from './auth.js';
import { createBookingLimiter, createConnectionLimiter, createRateLimiter } from './limits.js';
import { sessionKey } from './secrets.js';
import { adminClientAllowed, loadTls } from './tls.js';
import * as views from './views.js';

const config = loadConfig();
requireUnprivileged(config);
const tls = config.production ? loadTls(config) : null;
const otpKey = getOtpKey(config);
const { db, vault } = await openDatabase(config.dataDir, otpKey, { server: true, recipient: loadRecipient(config) });
const sessionIntegrityKey = sessionKey(otpKey);
const limit = 4096;
const jsonDecoder = new TextDecoder('utf-8', { fatal: true });
const assets = new Map([
  ['style.css', 'text/css; charset=utf-8'], ['app.js', 'text/javascript; charset=utf-8'],
  ['favicon.png', 'image/png'], ['hero.webp', 'image/webp'], ['wheel.webp', 'image/webp'],
  ['handbuilding.webp', 'image/webp'], ['glazing.webp', 'image/webp'],
].map(([file, type]) => [`/assets/${file}`, { type, body: readFileSync(new URL(`../public/${file}`, import.meta.url)) }]));

const csp = [
  "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", "connect-src 'self'",
  "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "worker-src 'none'",
  "require-trusted-types-for 'script'", "trusted-types 'none'",
].join('; ');
const proxyHeaders = ['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip'];
const bookingId = /^[a-f0-9]{16}$/;
const takeBookingAttempt = createBookingLimiter();
const takePublicRequest = createRateLimiter({ interval: 10000, maxTotal: 1200, perNetwork: 120 });
const takeAdminRequest = createRateLimiter({ interval: 10000, maxTotal: 120, perNetwork: 120 });
const takeConnection = createRateLimiter({ interval: 1000, maxTotal: 120, perNetwork: 24 });
const takeAdminConnection = createRateLimiter({ interval: 1000, maxTotal: 24, perNetwork: 24 });
const trackConnection = createConnectionLimiter(24);
const trackAdminConnection = createConnectionLimiter(24);
let verifyingPassword = false;
let nextLoginLimitLog = 0;
const limitEvents = {};

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function send(res, status, type, body) {
  res.writeHead(status, { 'Content-Type': type });
  res.end(body);
}

function json(res, status, value) {
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(value));
}

function html(res, status, value) {
  send(res, status, 'text/html; charset=utf-8', value);
}

function requireMethod(req, res, method) {
  if (req.method === method) return;
  res.setHeader('Allow', method);
  throw new RequestError(405, 'Метод не поддерживается.');
}

function requireOrigin(req) {
  const fetchSite = req.headersDistinct['sec-fetch-site'];
  if (req.headersDistinct.origin?.length !== 1 || req.headers.origin !== config.origin.origin
    || (fetchSite && (fetchSite.length !== 1 || fetchSite[0] !== 'same-origin'))) {
    throw new RequestError(403, 'Источник запроса запрещён.');
  }
}

function requireCsrf(req, session) {
  requireOrigin(req);
  if (req.headersDistinct['x-csrf-token']?.length !== 1 || !csrfMatches(session, req.headers['x-csrf-token'])) {
    throw new RequestError(403, 'Недействительный защитный токен.');
  }
}

function requireFormToken(req, purpose) {
  requireOrigin(req);
  if (req.headersDistinct['x-csrf-token']?.length !== 1 || !formTokenMatches(sessionIntegrityKey, config, req, purpose)) {
    throw new RequestError(403, 'Форма устарела. Обновите страницу и повторите отправку.');
  }
}

function requireEmptyBody(req) {
  if (req.headersDistinct['transfer-encoding'] || Number(req.headers['content-length'] ?? 0) !== 0) {
    throw new RequestError(400, 'Запрос не должен содержать тело.');
  }
}

async function readJson(req, res, allowedFields) {
  const type = req.headers['content-type'] ?? '';
  if (req.headersDistinct['content-type']?.length !== 1 || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(type)
    || req.headersDistinct['content-encoding']) {
    throw new RequestError(415, 'Отправьте JSON в UTF-8.');
  }
  if (Number(req.headers['content-length']) > limit) throw new RequestError(413, 'Слишком большой запрос.');
  const body = await new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      if (size > limit) return;
      size += chunk.length;
      if (size > limit) {
        req.pause();
        res.setHeader('Connection', 'close');
        reject(new RequestError(413, 'Слишком большой запрос.'));
      } else {
        chunks.push(chunk);
      }
    });
    req.once('end', () => {
      if (size > limit) return;
      try {
        const body = JSON.parse(jsonDecoder.decode(Buffer.concat(chunks)));
        if (!body || Object.getPrototypeOf(body) !== Object.prototype) throw new Error('Expected object');
        resolve(body);
      } catch {
        reject(new RequestError(400, 'Не удалось прочитать JSON.'));
      }
    });
    req.once('error', reject);
  });
  if (Object.keys(body).some(key => !allowedFields.includes(key))) throw inputError();
  return body;
}

function enforceQuota(res, retryAfter, message = 'Слишком много запросов. Попробуйте позже.') {
  if (retryAfter > 0) {
    res.setHeader('Retry-After', String(retryAfter));
    throw new RequestError(429, message);
  }
}

function inputError(message = 'Проверьте поля формы.') {
  return new RequestError(422, message);
}

function audit(event, details = {}) {
  console.info(JSON.stringify({ event, at: new Date().toISOString(), ...details }));
}

function countLimitEvent(event) {
  limitEvents[event] = (limitEvents[event] ?? 0) + 1;
}

if (config.production) {
  setInterval(() => {
    if (Object.keys(limitEvents).length === 0) return;
    audit('traffic_limits', { counts: { ...limitEvents } });
    for (const event of Object.keys(limitEvents)) delete limitEvents[event];
  }, 60000).unref();
}

function bookingFields(body) {
  const { workshop, name, email, guests, comment = '', consent } = body;
  if (typeof workshop !== 'string' || !/^[a-z-]{1,40}$/.test(workshop)
    || !db.prepare('SELECT 1 FROM workshops WHERE slug = ?').get(workshop)) throw inputError('Выберите мастер-класс.');
  if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 80 || /[\p{Cc}\p{Bidi_Control}]/u.test(name)) throw inputError('Укажите имя от 2 до 80 символов.');
  if (typeof email !== 'string' || email.length > 254 || !/^[^\s@<>]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(email)
    || /[\p{Cc}\p{Bidi_Control}]/u.test(email)) throw inputError('Укажите действительный адрес электронной почты.');
  if (!Number.isInteger(guests) || guests < 1 || guests > 4) throw inputError('Укажите от одного до четырёх участников.');
  if (typeof comment !== 'string' || comment.length > 500 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Bidi_Control}]/u.test(comment)) {
    throw inputError('Проверьте пожелания. Допустимо до 500 символов обычного текста.');
  }
  if (consent !== true) throw inputError('Подтвердите согласие на обработку данных.');
  return { workshop, name: name.trim(), email, guests, comment: comment.trim() };
}

async function publicApi(req, res, path, ip) {
  if (path === '/api/workshops') {
    requireMethod(req, res, 'GET');
    return json(res, 200, { workshops: listWorkshops(db) });
  }
  if (path === '/api/bookings') {
    requireMethod(req, res, 'POST');
    requireFormToken(req, 'booking');
    const requestRetry = takeBookingAttempt(ip);
    if (requestRetry && config.production) countLimitEvent('booking_requests');
    enforceQuota(res, requestRetry);
    const fields = bookingFields(await readJson(req, res, ['workshop', 'name', 'email', 'guests', 'comment', 'consent']));
    const id = randomBytes(8).toString('hex');
    const storageRetry = await insertPublicBooking(db, vault, { id, ...fields });
    if (storageRetry && config.production) countLimitEvent('booking_capacity');
    enforceQuota(res, storageRetry);
    return json(res, 201, { id, status: 'new' });
  }
  throw new RequestError(404, 'Ресурс не найден.');
}

async function adminApi(req, res, path, query, ip) {
  if (path === '/api/admin/login') {
    requireMethod(req, res, 'POST');
    requireFormToken(req, 'login');
    const { username, password, code } = await readJson(req, res, ['username', 'password', 'code']);
    if (typeof username !== 'string' || !usernameFormat.test(username) || typeof password !== 'string'
      || password.length < 1 || password.length > 128 || typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) throw inputError();
    if (verifyingPassword) {
      res.setHeader('Retry-After', '2');
      throw new RequestError(429, 'Проверка уже выполняется. Попробуйте ещё раз.');
    }
    const now = Date.now();
    const retryAfter = reserveLoginAttempt(db, now);
    if (retryAfter && now >= nextLoginLimitLog) {
      audit('admin_login_rate_limited');
      nextLoginLimitLog = now + retryAfter * 1000;
    }
    enforceQuota(res, retryAfter, 'Слишком много попыток входа. Попробуйте позже.');
    verifyingPassword = true;
    try {
      const token = await login(db, otpKey, sessionIntegrityKey, ip, { username, password, code });
      if (!token) {
        audit('admin_login_failed');
        throw new RequestError(401, 'Неверный логин, пароль или код.');
      }
      audit('admin_login_succeeded');
      res.setHeader('Set-Cookie', cookie(config, token));
      return res.writeHead(204).end();
    } finally {
      verifyingPassword = false;
    }
  }
  const session = currentSession(db, sessionIntegrityKey, config, req, ip);
  if (!session) throw new RequestError(401, 'Войдите в панель администратора.');
  if (path === '/api/admin/session') {
    requireMethod(req, res, 'GET');
    return json(res, 200, { username: readAdminName(db, otpKey, session.username), csrf: session.csrf,
      remainingMs: Math.max(0, session.idleUntil - Date.now()) });
  }
  if (path === '/api/admin/logout') {
    requireMethod(req, res, 'POST');
    requireCsrf(req, session);
    requireEmptyBody(req);
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.hash);
    audit('admin_logout');
    res.setHeader('Set-Cookie', cookie(config, ''));
    return res.writeHead(204).end();
  }
  if (path === '/api/admin/bookings') {
    requireMethod(req, res, 'GET');
    const status = query.get('status') ?? '';
    const page = query.get('page') ?? '1';
    if ((status && !statuses.includes(status)) || !/^[1-9][0-9]{0,5}$/.test(page)) throw inputError('Проверьте фильтр и номер страницы.');
    const active = activeSession(db, sessionIntegrityKey, session.hash, ip, Date.now(), true);
    if (!active) throw new RequestError(401, 'Войдите в панель администратора.');
    const result = listBookings(db, vault, status, Number(page));
    return json(res, 200, { ...result, remainingMs: Math.max(0, active.idleUntil - Date.now()) });
  }
  const parts = path.split('/');
  const contactRequest = parts.length === 6 && parts[5] === 'contact';
  if ((parts.length === 5 || contactRequest) && parts[3] === 'bookings' && bookingId.test(parts[4])) {
    requireMethod(req, res, contactRequest ? 'POST' : 'PATCH');
    requireCsrf(req, session);
    const { status, version } = await readJson(req, res, contactRequest ? ['version'] : ['status', 'version']);
    if ((!contactRequest && !statuses.includes(status)) || !Number.isSafeInteger(version) || version < 1) {
      throw inputError('Проверьте статус и версию заявки.');
    }
    const result = contactRequest
      ? releaseContact(db, vault, sessionIntegrityKey, parts[4], version, session, ip)
      : changeStatus(db, vault, sessionIntegrityKey, parts[4], status, version, session, ip);
    if (result.error === 401) throw new RequestError(401, 'Войдите в панель администратора.');
    if (result.error === 404) throw new RequestError(404, 'Заявка не найдена.');
    if (result.error === 409) throw new RequestError(409, 'Заявка уже изменилась. Обновите список.');
    if (contactRequest) {
      if (result.retryAfter) countLimitEvent('contact_reads');
      enforceQuota(res, result.retryAfter, 'Лимит просмотра контактов исчерпан. Попробуйте позже.');
      audit('admin_contact_released', { actorRef: session.username, bookingId: parts[4], version });
      return json(res, 200, result.contact);
    }
    audit('admin_booking_status_changed', { actorRef: session.username, bookingId: result.id, status: result.status, version: result.version });
    return json(res, 200, result);
  }
  throw new RequestError(404, 'Ресурс не найден.');
}

const pages = new Map([
  ['/', () => views.home(listWorkshops(db))], ['/workshops', () => views.catalog(listWorkshops(db))],
  ['/studio', views.studio], ['/privacy', views.privacy],
]);

async function handle(req, res) {
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  if (config.production) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  const target = req.url ?? '';
  const index = target.indexOf('?');
  const path = index < 0 ? target : target.slice(0, index);
  const api = path.startsWith('/api/');
  try {
    const ip = canonicalIp(req.socket.remoteAddress);
    if (!ip) throw new RequestError(403, 'Доступ запрещён.');
    const adminPath = path === '/admin' || path === '/api/admin' || path.startsWith('/api/admin/');
    const allowedAdmin = adminPath && ip === config.adminIp && !proxyHeaders.some(name => name in req.headers)
      && adminClientAllowed(config, req.socket);
    if (config.production) {
      const retryAfter = (allowedAdmin ? takeAdminRequest : takePublicRequest)(ip);
      if (retryAfter) countLimitEvent(allowedAdmin ? 'admin_requests' : 'public_requests');
      enforceQuota(res, retryAfter);
    }
    if (req.headersDistinct.host?.length !== 1 || req.headers.host !== config.origin.host) throw new RequestError(421, 'Адрес сервера не совпадает.');
    if (target.length > 2048 || !/^\/[A-Za-z0-9._/-]*$/.test(path) || path.startsWith('//')) throw new RequestError(404, 'Ресурс не найден.');
    const query = new URLSearchParams(index < 0 ? '' : target.slice(index + 1));
    if (adminPath && !allowedAdmin) {
      throw new RequestError(404, 'Ресурс не найден.');
    }
    if (req.headersDistinct.upgrade) throw new RequestError(400, 'Переключение протокола не поддерживается.');
    if (['GET', 'HEAD'].includes(req.method)) requireEmptyBody(req);
    if (adminPath && api) return await adminApi(req, res, path, query, ip);
    if (api) return await publicApi(req, res, path, ip);
    if (!['GET', 'HEAD'].includes(req.method)) {
      res.setHeader('Allow', 'GET, HEAD');
      throw new RequestError(405, 'Метод не поддерживается.');
    }
    if (path === '/admin') {
      const session = currentSession(db, sessionIntegrityKey, config, req, ip);
      const csrf = session ? null : issueFormToken(sessionIntegrityKey, config, req, res, 'login');
      return html(res, 200, views.admin(session, csrf));
    }
    if (path === '/booking') {
      const csrf = issueFormToken(sessionIntegrityKey, config, req, res, 'booking');
      return html(res, 200, views.booking(listWorkshops(db), query.get('workshop'), csrf));
    }
    const asset = assets.get(path);
    if (asset) {
      res.setHeader('Cache-Control', asset.type.startsWith('image/') ? 'public, max-age=3600' : 'no-cache');
      return send(res, 200, asset.type, asset.body);
    }
    const render = pages.get(path);
    if (render) return html(res, 200, render(query));
    return html(res, 404, views.notFound());
  } catch (error) {
    if (res.destroyed || res.headersSent) return;
    const sqliteCode = error.code === 'ERR_SQLITE_ERROR' ? error.errcode & 0xff : 0;
    const unavailable = [5, 6, 13].includes(sqliteCode);
    const status = error instanceof RequestError ? error.status : unavailable ? 503 : 500;
    if (status === 500) console.error(`Ошибка обработки запроса: ${error.code ?? error.name}`);
    if (sqliteCode === 13 && config.production) countLimitEvent('storage_full');
    if (unavailable) res.setHeader('Retry-After', sqliteCode === 13 ? '60' : '1');
    const message = error instanceof RequestError ? error.message : unavailable ? 'Хранилище временно недоступно. Попробуйте позже.' : 'Внутренняя ошибка сервера.';
    if (!req.complete) res.setHeader('Connection', 'close');
    if (api) return json(res, status, { error: message });
    if (status === 404) return html(res, status, views.notFound());
    return send(res, status, 'text/plain; charset=utf-8', message);
  }
}

const options = { maxHeaderSize: 8192, headersTimeout: 8000, requestTimeout: 12000, shouldUpgradeCallback: () => false,
  connectionsCheckingInterval: 1000, keepAliveTimeout: 3000 };
const server = config.production ? https.createServer({ ...options, ...tls, handshakeTimeout: 8000 },
  handle) : http.createServer(options, handle);
server.maxRequestsPerSocket = 100;
server.maxConnections = 256;
server.setTimeout(15000, socket => socket.destroy());
server.on('checkContinue', (_req, res) => res.writeHead(417, { Connection: 'close' }).end());
if (config.production) {
  server.on('connection', socket => {
    const ip = canonicalIp(socket.remoteAddress);
    const adminPeer = ip === config.adminIp;
    if (!ip || (adminPeer ? takeAdminConnection : takeConnection)(ip)) {
      countLimitEvent('connection_rate');
      socket.destroy();
      return;
    }
    const release = (adminPeer ? trackAdminConnection : trackConnection)(ip);
    if (release) socket.once('close', release);
    else {
      countLimitEvent('concurrent_connections');
      socket.destroy();
    }
  });
  server.on('drop', () => countLimitEvent('server_connections'));
}
if (config.production && process.platform !== 'win32') {
  process.on('SIGHUP', () => {
    try {
      server.setSecureContext(loadTls(config));
      audit('tls_certificate_reloaded');
    } catch {
      audit('tls_certificate_reload_failed');
    }
  });
}
server.listen(config.port, config.bind, () => console.log(`Тихая форма: ${config.origin.origin}`));
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => server.close(() => db.close()));
}
