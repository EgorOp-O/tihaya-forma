import { writeSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { randomBytes, randomUUID } from 'node:crypto';
import { checkRouteInput, readJson, RequestError, requestBodies } from './api-input.js';
import { startMonitoring } from './monitor.js';
import { canonicalIp, loadConfig, requireUnprivileged } from './config.js';
import { activeSession, changeStatus, holdStorageLease, openVisitorStore, listBookings, openDatabase, releaseContact, revokeSessions, statuses } from './db.js';
import { loadRecipient } from './contacts.js';
import { acceptablePassword, adminEnrollmentReady, confirmAdminAction, changeAdminPassword, cookie, csrfMatches, currentSession, formTokenMatches, getOtpKey, issueFormToken, login,
  otpFormat, readAdminName, recoveryFormat, reserveLoginAttempt, usernameFormat } from './auth.js';
import { createBookingLimiter, createConcurrencyLimiter, createRateLimiter, networkKey } from './limits.js';
import { scopedRef, sessionKey } from './secrets.js';
import { adminClientAllowed, loadTls } from './tls.js';
import { clientIdentity } from './proxy.js';
import { adminResource, apiFetchAllowed, canonicalPath, resolveApiRoute } from './api-routes.js';
import { responseBody } from './api-output.js';
import { assets, appScript, adminScript, stylesheet } from './assets.js';
import * as views from './views.js';

// Terminate after a fatal failure. Never include request data or arbitrary exception messages.
function fatal(origin) {
  try {
    writeSync(2, JSON.stringify({ event: 'fatal_error', at: new Date().toISOString(), origin }) + '\n');
  } finally { process.exit(1); }
}
process.on('uncaughtException', () => fatal('exception'));
process.on('unhandledRejection', () => fatal('rejection'));

const config = loadConfig();
requireUnprivileged(config);
const lease = holdStorageLease(config.dataDir);
const tls = config.production ? loadTls(config) : null;
const adminTls = config.production ? loadTls(config, Date.now(), true) : null;
const otpKey = getOtpKey(config);
const { db, vault } = await openDatabase(config.dataDir, otpKey, {
  server: true, recipient: loadRecipient(config),
  confirmAction: (connection, session, code) => confirmAdminAction(connection, otpKey, session, code, Date.now(), config.adminApproval),
});
const visitors = openVisitorStore(config.dataDir, vault);
const offlineContacts = config.production || Boolean(vault.recipient);
// Form retries survive restarts. Administrative sessions do not.
const formKey = sessionKey(otpKey);
const sessionIntegrityKey = randomBytes(32);
const scriptPolicy = script => [
  "default-src 'none'", `script-src '${script.integrity}'`, "style-src 'self'", "img-src 'self'", "connect-src 'self'",
  "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "worker-src 'none'",
  "object-src 'none'", "frame-src 'none'", "media-src 'none'", "manifest-src 'self'",
  "script-src-attr 'none'", "style-src-attr 'none'",
  "require-trusted-types-for 'script'", "trusted-types 'none'",
].join('; ');
const csp = scriptPolicy(appScript);
const privateCsp = scriptPolicy(adminScript);
const panelAssets = new Set([adminScript.path, stylesheet.path, '/assets/style.css', '/assets/favicon.png', '/favicon.ico']);
const takeBookingAttempt = createBookingLimiter();
const takePublicRequest = createRateLimiter({ interval: 10000, maxTotal: 1200, perNetwork: 120 });
const takeAdminRequest = createRateLimiter({ interval: 10000, maxTotal: 120, perNetwork: 120 });
const takeConnection = createRateLimiter({ interval: 1000, maxTotal: 240, perNetwork: config.peerConnections });
const takeAdminConnection = createRateLimiter({ interval: 1000, maxTotal: 120, perNetwork: config.peerConnections });
const trackConnection = createConcurrencyLimiter(config.peerConnections);
const trackAdminConnection = createConcurrencyLimiter(config.peerConnections);
const socketsWithResponse = new WeakSet();
let verifyingPassword = false;
const limitEvents = {};
const meter = config.production ? startMonitoring(audit) : null;
const takeBookingWrite = createConcurrencyLimiter(4, 16);
const takeAdminWrite = createConcurrencyLimiter(8, 8);
let nextLoginLimitAudit = 0;
let nextRequestErrorLog = 0;

function send(res, status, type, body) {
  res.writeHead(status, { 'Content-Type': type });
  res.end(body);
}

function json(res, status, value) {
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(value));
}

function apiSuccess(res, operation, value) {
  const body = responseBody(operation, value, offlineContacts);
  return json(res, operation === 'createBooking' ? 201 : 200, body);
}

function html(res, status, value) {
  send(res, status, 'text/html; charset=utf-8', value);
}

function requireMethod(req, res, method) {
  if (req.method === method || (method === 'GET' && req.method === 'HEAD')) return;
  res.setHeader('Allow', method === 'GET' ? 'GET, HEAD' : method);
  throw new RequestError(405, 'Метод не поддерживается.');
}

const privateListener = req => config.production && req.socket.localPort === config.adminPort;
const requestOrigin = req => privateListener(req) ? config.adminOrigin : config.origin;

function requireOrigin(req) {
  const fetchSite = req.headersDistinct['sec-fetch-site'];
  if (req.headersDistinct.origin?.length !== 1 || req.headers.origin !== requestOrigin(req).origin
    || (fetchSite && (fetchSite.length !== 1 || fetchSite[0] !== 'same-origin'))) {
    throw new RequestError(403, 'Источник запроса запрещён.');
  }
}

function adminBrowserAllowed(req) {
  const site = req.headersDistinct['sec-fetch-site'];
  return !site || (site.length === 1 && (site[0] === 'same-origin' ||
    (site[0] === 'none' && (req.method === 'GET' || req.method === 'HEAD'))));
}

function requireCsrf(req, session) {
  requireOrigin(req);
  if (req.headersDistinct['x-csrf-token']?.length !== 1 || !csrfMatches(session, req.headers['x-csrf-token'])) {
    throw new RequestError(403, 'Недействительный защитный токен.');
  }
}

function requireFormToken(req, purpose) {
  requireOrigin(req);
  if (req.headersDistinct['x-csrf-token']?.length !== 1 || !formTokenMatches(formKey, config, req, purpose)) {
    throw new RequestError(403, 'Форма устарела. Обновите страницу и повторите отправку.');
  }
}

function requireEmptyBody(req) {
  if (req.headersDistinct['transfer-encoding'] || Number(req.headers['content-length'] ?? 0) !== 0) {
    throw new RequestError(400, 'Запрос не должен содержать тело.');
  }
}

function catalogCors(req, res) {
  res.setHeader('Vary', 'Origin, Access-Control-Request-Method, Access-Control-Request-Headers');
  const origin = req.headersDistinct.origin;
  if (origin?.length !== 1 || !config.catalogOrigins.has(origin[0])) return;
  if (req.method === 'OPTIONS') {
    const method = req.headersDistinct['access-control-request-method'];
    if (method?.length !== 1 || !['GET', 'HEAD'].includes(method[0]) ||
        req.headersDistinct['access-control-request-headers']) return;
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD');
  } else if (!['GET', 'HEAD'].includes(req.method)) return;
  res.setHeader('Access-Control-Allow-Origin', origin[0]);
}

function enforceQuota(res, retryAfter, message = 'Слишком много запросов. Попробуйте позже.', event = 'rate_limit') {
  if (retryAfter > 0) {
    if (config.production) countLimitEvent(event);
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
    if (Object.keys(limitEvents).length) {
      audit('traffic_limits', { counts: { ...limitEvents } });
      for (const event of Object.keys(limitEvents)) delete limitEvents[event];
    }
  }, 60000).unref();
}

function bookingFields(body) {
  const { workshop, name, email, guests, comment = '', consent, website = '' } = body;
  if (website !== '') throw inputError();
  if (!/^[a-z-]{1,40}$/.test(workshop)) throw inputError('Выберите мастер-класс.');
  if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 80 || /[\p{Cc}\p{Bidi_Control}]/u.test(name)) throw inputError('Укажите имя от 2 до 80 символов.');
  if (typeof email !== 'string' || email.length > 254 || !/^[^\s@<>]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(email)
    || /[\p{Cc}\p{Bidi_Control}]/u.test(email)) throw inputError('Укажите действительный адрес электронной почты.');
  if (!Number.isInteger(guests) || guests < 1 || guests > 4) throw inputError('Укажите от одного до четырёх участников.');
  if (typeof comment !== 'string' || comment.length > 500 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Bidi_Control}]/u.test(comment)) {
    throw inputError('Проверьте пожелания. Допустимо до 500 символов обычного текста.');
  }
  if (consent !== true) throw inputError('Подтвердите согласие на обработку данных.');
  if (!visitors.hasWorkshop(workshop)) throw inputError('Выберите мастер-класс.');
  return { workshop, name: name.trim(), email, guests, comment: comment.trim() };
}

async function publicApi(req, res, operation, ip) {
  if (operation === 'listWorkshops') {
    return apiSuccess(res, operation, { workshops: visitors.workshops() });
  }
  if (operation === 'createBooking') {
    requireFormToken(req, 'booking');
    const requestRetry = takeBookingAttempt(ip);
    enforceQuota(res, requestRetry, undefined, 'booking_requests');
    const fields = bookingFields(await readJson(req, res, requestBodies.createBooking));
    const id = randomBytes(8).toString('hex');
    const source = scopedRef(vault.trafficKey, 'booking-source', networkKey(ip));
    const retryRef = scopedRef(vault.trafficKey, 'booking-retry', JSON.stringify([req.headers['x-csrf-token'], fields]));
    const result = await visitors.book({ id, ...fields }, source, retryRef);
    enforceQuota(res, result.retryAfter, undefined, 'booking_capacity');
    return apiSuccess(res, operation, { id: result.id, status: 'new' });
  }
  throw new RequestError(404, 'Ресурс не найден.');
}

function requireConfirmation(res, result, session) {
  if (result.error === 429) enforceQuota(res, result.retryAfter, undefined, 'admin_confirmation');
  if (result.error === 403 || result.error === 401) {
    audit('admin_confirmation_failed', { actorRef: session.username });
    if (result.error === 401) {
      clearAdminBrowser(res);
      throw new RequestError(401, 'Войдите в панель администратора.');
    }
    throw new RequestError(403, 'Код неверен или уже использован. Дождитесь следующего кода.');
  }
}

async function adminApi(req, res, { operation, id, method }, query, ip) {
  if (operation === 'adminLogin') {
    requireFormToken(req, 'login');
    if (config.production && !config.adminApproval?.pin) {
      throw new RequestError(503, 'Вход пока не подтверждён владельцем сервера.');
    }
    const { username, password, code } = await readJson(req, res, requestBodies.adminLogin);
    if (typeof username !== 'string' || !usernameFormat.test(username) || typeof password !== 'string'
      || password.length < 1 || password.length > 128 || typeof code !== 'string'
      || !(otpFormat.test(code) || recoveryFormat.test(code))) throw inputError();
    if (verifyingPassword) {
      enforceQuota(res, 2, 'Проверка уже выполняется. Попробуйте ещё раз.', 'password_busy');
    }
    const usernameRef = scopedRef(vault.trafficKey, 'login-user', username);
    const source = scopedRef(vault.trafficKey, 'login-source', networkKey(ip));
    const retryAfter = reserveLoginAttempt(db, source, usernameRef);
    const now = Date.now();
    if (retryAfter && (!config.production || now >= nextLoginLimitAudit)) {
      audit('admin_login_rate_limited', { usernameRef });
      nextLoginLimitAudit = now + 60000;
    }
    enforceQuota(res, retryAfter, 'Слишком много попыток входа. Попробуйте позже.', 'admin_login');
    verifyingPassword = true;
    try {
      const token = await login(db, otpKey, sessionIntegrityKey, ip, { username, password, code }, vault.trafficKey, config.adminApproval);
      if (!token) {
        audit('admin_login_failed', { usernameRef });
        throw new RequestError(401, 'Неверный логин, пароль или код.');
      }
      audit('admin_login_succeeded', { usernameRef });
      res.setHeader('Set-Cookie', cookie(config, token));
      return res.writeHead(204).end();
    } finally {
      verifyingPassword = false;
    }
  }
  const session = currentSession(db, sessionIntegrityKey, config, req, ip, otpKey);
  if (!session) throw new RequestError(401, 'Войдите в панель администратора.');
  if (method !== 'GET') requireCsrf(req, session);
  if (operation === 'changeAdminPassword') {
    const { password, newPassword, code } = await readJson(req, res, requestBodies.changeAdminPassword);
    if (typeof password !== 'string' || password.length < 1 || password.length > 128 ||
        typeof newPassword !== 'string' || newPassword.length < 16 || newPassword.length > 128 ||
        newPassword === password || typeof code !== 'string' || !otpFormat.test(code)) throw inputError();
    if (verifyingPassword) enforceQuota(res, 2);
    const name = readAdminName(db, otpKey, session.username);
    if (!acceptablePassword(newPassword, name)) {
      throw inputError('Используйте от 16 до 128 символов без логина, названия студии и домена проекта.');
    }
    const ref = scopedRef(vault.trafficKey, 'login-user', name);
    const source = scopedRef(vault.trafficKey, 'login-source', networkKey(ip));
    enforceQuota(res, reserveLoginAttempt(db, source, ref), undefined, 'admin_password');
    verifyingPassword = true;
    try {
      if (!(await changeAdminPassword(db, otpKey, sessionIntegrityKey, session, ip, { password, newPassword, code }, config.adminApproval))) {
        audit('admin_password_change_failed', { usernameRef: ref });
        throw new RequestError(403, 'Проверьте текущий пароль и новый код из приложения.');
      }
    } finally { verifyingPassword = false; }
    audit('admin_password_changed', { usernameRef: ref });
    clearAdminBrowser(res);
    return res.writeHead(204).end();
  }
  if (operation === 'getAdminSession') {
    return apiSuccess(res, operation, { username: readAdminName(db, otpKey, session.username), csrf: session.csrf,
      remainingMs: Math.max(0, session.idleUntil - Date.now()) });
  }
  if (operation === 'adminLogout' || operation === 'revokeAdminSessions') {
    if (operation === 'revokeAdminSessions') {
      const { code } = await readJson(req, res, requestBodies.revokeAdminSessions);
      if (typeof code !== 'string' || !otpFormat.test(code)) throw inputError('Нужен новый код из приложения.');
      requireConfirmation(res, revokeSessions(db, sessionIntegrityKey, session, ip, code), session);
      audit('admin_sessions_revoked', { actorRef: session.username });
    } else {
      requireEmptyBody(req);
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.hash);
      audit('admin_logout');
    }
    clearAdminBrowser(res);
    return res.writeHead(204).end();
  }
  if (operation === 'listBookings') {
    const status = query.get('status') ?? '';
    const page = query.get('page') ?? '1';
    if ((status && !statuses.includes(status)) || !/^[1-9][0-9]{0,5}$/.test(page)) throw inputError('Проверьте фильтр и номер страницы.');
    const active = activeSession(db, sessionIntegrityKey, session.hash, ip, Date.now(), true);
    if (!active) throw new RequestError(401, 'Войдите в панель администратора.');
    const result = listBookings(db, vault, status, Number(page));
    return apiSuccess(res, operation, { ...result, remainingMs: Math.max(0, active.idleUntil - Date.now()) });
  }
  const contactRequest = operation === 'releaseBookingContact';
  if (contactRequest || operation === 'updateBookingStatus') {
    const schema = contactRequest ? requestBodies.releaseBookingContact : requestBodies.updateBookingStatus;
    const { status, version, code } = await readJson(req, res, schema);
    if (typeof code !== 'string' || !otpFormat.test(code)) throw inputError('Введите новый шестизначный код из приложения.');
    if ((!contactRequest && !statuses.includes(status)) || !Number.isSafeInteger(version) || version < 1) {
      throw inputError('Проверьте статус и версию заявки.');
    }
    const result = contactRequest
      ? releaseContact(db, vault, sessionIntegrityKey, id, version, session, ip, Date.now(), code)
      : changeStatus(db, vault, sessionIntegrityKey, id, status, version, session, ip, code);
    requireConfirmation(res, result, session);
    if (result.error === 404) throw new RequestError(404, 'Заявка не найдена.');
    if (result.error === 409) throw new RequestError(409, 'Заявка уже изменилась. Обновите список.');
    if (contactRequest) {
      enforceQuota(res, result.retryAfter, 'Лимит просмотра контактов исчерпан. Попробуйте позже.', 'contact_reads');
      const body = responseBody(operation, result.contact, offlineContacts, id);
      audit('admin_contact_released', { actorRef: session.username, bookingId: id, version });
      return json(res, 200, body);
    }
    audit('admin_booking_status_changed', { actorRef: session.username, bookingId: result.id, status: result.status, version: result.version });
    return apiSuccess(res, operation, result);
  }
  throw new RequestError(404, 'Ресурс не найден.');
}

function clearAdminBrowser(res) {
  res.setHeader('Clear-Site-Data', '"cache", "cookies", "storage"');
  res.setHeader('Set-Cookie', cookie(config, ''));
}

const pages = new Map([
  ['/', () => views.home(visitors.workshops())], ['/workshops', () => views.catalog(visitors.workshops())],
  ['/studio', views.studio], ['/privacy', views.privacy],
]);

const utilities = new Set(['/healthz', '/robots.txt', '/.well-known/security.txt']);
function pageMethods(path) {
  if (pages.has(path) || assets.has(path) || utilities.has(path) || path === '/admin' || path === '/booking') return 'GET, HEAD';
  return null;
}

function publicUtility(res, path) {
  if (path === '/healthz') {
    try {
      if (!visitors.workshops().length) throw new Error('Storage unavailable');
      return json(res, 200, { status: 'ok' });
    } catch { return json(res, 503, { status: 'unavailable' }); }
  }
  const body = path === '/robots.txt' ? 'User-agent: *\nDisallow: /admin\nDisallow: /api/admin/\n'
    : `Contact: ${config.securityContact}\nExpires: ${new Date(Date.now() + 30 * 86400000).toISOString()}\nCanonical: ${config.origin.origin}/.well-known/security.txt\nPreferred-Languages: ru, en\n`;
  return send(res, 200, 'text/plain; charset=utf-8', body);
}

function sendAsset(req, res, asset) {
  res.setHeader('Cache-Control', asset.versioned ? 'public, max-age=86400, immutable, no-transform'
    : asset.type.startsWith('image/') ? 'public, max-age=3600' : 'no-cache');
  res.setHeader('ETag', asset.etag);
  res.setHeader('Last-Modified', new Date(asset.modified).toUTCString());
  const etags = req.headers['if-none-match'];
  const fresh = etags !== undefined
    ? etags.split(',').some(tag => ['*', asset.etag].includes(tag.trim().replace(/^W\//, '')))
    : asset.modified <= Date.parse(req.headers['if-modified-since']);
  if (fresh) return res.writeHead(304).end();
  return send(res, 200, asset.type, asset.body);
}

function reportError(error, requestId) {
  const code = typeof error?.code === 'string' && /^E[A-Z_0-9]{1,48}$/.test(error.code) ? error.code : 'UNEXPECTED';
  console.error(JSON.stringify({ event: 'server_error', at: new Date().toISOString(), requestId, code }));
}

async function handle(req, res) {
  socketsWithResponse.add(req.socket);
  const requestId = randomUUID();
  res.setHeader('X-Request-Id', requestId);
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('Origin-Agent-Cluster', '?1');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  if (config.production) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains' + (config.hstsPreload ? '; preload' : ''));
  const target = req.url ?? '';
  const index = target.indexOf('?');
  const rawPath = index < 0 ? target : target.slice(0, index);
  const path = target.length <= 2048 ? canonicalPath(rawPath) : null;
  const route = path && resolveApiRoute(path);
  const allow = route?.allow ?? pageMethods(path);
  const api = rawPath.startsWith('/api/');
  meter?.track(res);
  let release;
  try {
    const adminPath = adminResource(rawPath);
    const privateAccess = privateListener(req);
    const ip = clientIdentity(config, req, privateAccess);
    if (!ip) throw new RequestError(adminPath ? 404 : 403, 'Доступ запрещён.');
    if (privateAccess && !adminPath && !panelAssets.has(path)) throw new RequestError(404, 'Ресурс не найден.');
    const allowedAdmin = (adminPath || privateAccess) && adminBrowserAllowed(req) && (config.production
      ? privateAccess && ip === '127.0.0.1' && adminClientAllowed(config, req.socket)
      : config.adminAddressAllowed(ip));
    if (config.production) {
      const retryAfter = (allowedAdmin ? takeAdminRequest : takePublicRequest)(ip);
      enforceQuota(res, retryAfter, undefined, allowedAdmin ? 'admin_requests' : 'public_requests');
    }
    if (req.headersDistinct.host?.length !== 1 || req.headers.host !== requestOrigin(req).host) throw new RequestError(421, 'Адрес сервера не совпадает.');
    if (!path || target.includes('#') || /[^\x21-\x7e]/.test(target)) throw new RequestError(404, 'Ресурс не найден.');
    if ((adminPath || privateAccess) && !allowedAdmin) {
      throw new RequestError(404, 'Ресурс не найден.');
    }
    if (allowedAdmin) {
      res.setHeader('Content-Security-Policy', privateCsp);
      res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
    }
    if (req.headersDistinct.upgrade) throw new RequestError(400, 'Переключение протокола не поддерживается.');
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) requireEmptyBody(req);
    if (path === '/api/workshops' && config.catalogOrigins.size) catalogCors(req, res);
    if (api && !route) throw new RequestError(404, 'Ресурс не найден.');
    const rawQuery = index < 0 ? '' : target.slice(index + 1);
    const query = new URLSearchParams(rawQuery);
    checkRouteInput(path, query, rawQuery, req.headersDistinct);
    if (api && req.method !== 'OPTIONS') {
      requireMethod(req, res, route.method);
      if (route.operation !== 'listWorkshops' && !apiFetchAllowed(req.headersDistinct)) {
        throw new RequestError(adminPath ? 404 : 403, 'Доступ запрещён.');
      }
      if (adminPath && route.method === 'GET') {
        const origin = req.headersDistinct.origin;
        if ((origin && (origin.length !== 1 || origin[0] !== requestOrigin(req).origin))
          || req.headers['sec-fetch-site'] === 'none') throw new RequestError(404, 'Ресурс не найден.');
      }
    }
    if (allow && path !== rawPath) {
      const location = new URL(requestOrigin(req));
      location.pathname = path;
      location.search = index < 0 ? '' : target.slice(index);
      return res.writeHead(308, { Location: location.href }).end();
    }
    if (allow && req.method === 'OPTIONS') return res.writeHead(204, { Allow: allow }).end();
    if (api && route.method !== 'GET') {
      release = (adminPath ? takeAdminWrite : takeBookingWrite)(ip);
      if (!release) enforceQuota(res, 2, undefined, adminPath ? 'admin_inflight' : 'booking_inflight');
    }
    if (adminPath && api) return await adminApi(req, res, route, query, ip);
    if (api) return await publicApi(req, res, route.operation, ip);
    if (!['GET', 'HEAD'].includes(req.method)) {
      res.setHeader('Allow', 'GET, HEAD');
      throw new RequestError(405, 'Метод не поддерживается.');
    }
    if (path === '/admin') {
      const session = currentSession(db, sessionIntegrityKey, config, req, ip, otpKey);
      const csrf = session ? null : issueFormToken(formKey, config, req, res, 'login');
      return html(res, 200, views.admin(session, csrf));
    }
    if (path === '/booking') {
      const csrf = issueFormToken(formKey, config, req, res, 'booking');
      return html(res, 200, views.booking(visitors.workshops(), query.get('workshop'), csrf));
    }
    if (utilities.has(path)) return publicUtility(res, path);
    if (path === adminScript.path) {
      const client = assets.get(path);
      return send(res, 200, client.type, client.body);
    }
    const asset = assets.get(path);
    if (asset) return sendAsset(req, res, asset);
    const render = pages.get(path);
    if (render) return html(res, 200, render(query));
    return html(res, 404, views.notFound());
  } catch (error) {
    if (res.destroyed || res.headersSent) return;
    const sqliteCode = error.code === 'ERR_SQLITE_ERROR' ? error.errcode & 0xff : 0;
    const unavailable = [5, 6, 13].includes(sqliteCode);
    const status = error instanceof RequestError ? error.status : unavailable ? 503 : 500;
    if (status === 500) {
      if (config.production) countLimitEvent('request_errors');
      const now = Date.now();
      if (!config.production || now >= nextRequestErrorLog) {
        reportError(error, requestId);
        nextRequestErrorLog = now + 10000;
      }
    }
    if (sqliteCode === 13 && config.production) countLimitEvent('storage_full');
    if (unavailable) res.setHeader('Retry-After', sqliteCode === 13 ? '60' : '1');
    const message = error instanceof RequestError ? error.message : unavailable ? 'Хранилище временно недоступно. Попробуйте позже.' : 'Внутренняя ошибка сервера.';
    if (!req.complete) res.setHeader('Connection', 'close');
    if (api || path === '/healthz') return json(res, status, { error: message });
    if (status === 404) return html(res, status, views.notFound());
    return send(res, status, 'text/plain; charset=utf-8', message);
  } finally {
    release?.();
  }
}

const options = { maxHeaderSize: 8192, headersTimeout: 8000, requestTimeout: 12000, shouldUpgradeCallback: () => false,
  connectionsCheckingInterval: 1000, keepAliveTimeout: 3000 };
const server = config.production ? https.createServer({ ...options, ...tls, handshakeTimeout: 8000 },
  handle) : http.createServer(options, handle);
const adminServer = config.production ? https.createServer({ ...options, ...adminTls, handshakeTimeout: 8000 }, handle) : null;
const listeners = adminServer ? [server, adminServer] : [server];

for (const server of listeners) {
  server.maxRequestsPerSocket = 100;
  server.maxConnections = config.maxConnections;
  server.setTimeout(15000, socket => socket.destroy());
  server.on('checkContinue', (req, res) => {
    socketsWithResponse.add(req.socket);
    res.writeHead(417, { Connection: 'close' }).end();
  });
  server.on('clientError', (error, socket) => {
    if (!socket.writable || socketsWithResponse.has(socket) || error.code === 'ECONNRESET') return socket.destroy();
    const status = error.code === 'HPE_HEADER_OVERFLOW' ? '431 Request Header Fields Too Large' : '400 Bad Request';
    socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  });
  server.on('error', error => {
    reportError(error);
    process.exit(1);
  });
  if (config.production) {
    server.on('connection', socket => {
      const ip = canonicalIp(socket.remoteAddress);
      const adminPeer = server === adminServer;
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
}

if (config.production && process.platform !== 'win32') {
  process.on('SIGHUP', () => {
    try {
      const publicContext = loadTls(config);
      const adminContext = loadTls(config, Date.now(), true);
      server.setSecureContext(publicContext);
      adminServer.setSecureContext(adminContext);
      audit('tls_certificate_reloaded');
    } catch {
      audit('tls_certificate_reload_failed');
    }
  });
}
await Promise.all([
  new Promise(resolve => server.listen(config.port, config.bind, resolve)),
  ...(adminServer ? [new Promise(resolve => adminServer.listen(config.adminPort, '127.0.0.1', resolve))] : []),
]);
if (config.production) {
  try {
    audit(adminEnrollmentReady(db, otpKey, config.adminApproval) ? 'admin_enrollment_ready' : 'admin_approval_required');
  } catch {
    audit('admin_enrollment_check_failed');
  }
}
console.log(`Тихая форма: ${config.origin.origin}`);

let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, async () => {
    if (stopping) return;
    stopping = true;
    await Promise.all(listeners.map(listener => new Promise(resolve => listener.close(resolve))));
    visitors.close();
    db.close();
    lease.close();
  });
}
