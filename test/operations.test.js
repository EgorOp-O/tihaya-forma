import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { checkApiQuery, checkRouteInput, decodeObject, readJson, requestBodies } from '../src/api-input.js';
import { adminResource, apiFetchAllowed, canonicalPath, resolveApiRoute } from '../src/api-routes.js';
import { responseBody } from '../src/api-output.js';
import { encryptForRecipient, fingerprint } from '../src/contacts.js';
import { createConcurrencyLimiter } from '../src/limits.js';
import { createTrafficMeter } from '../src/monitor.js';
import { loadConfig } from '../src/config.js';
import { checkPublicPages } from '../deploy/public-check.js';
import { appScript, adminScript, stylesheet, assets, scriptPolicy, verixEnabled, verixSdk } from '../src/assets.js';
import { admin, booking, catalog, home, privacy, studio } from '../src/views.js';

test('request paths have one spelling and administrative subpaths share one boundary', () => {
  for (const path of ['/', '/.well-known/security.txt', '/admin', '/api/workshops', '/assets/style.css']) {
    assert.equal(canonicalPath(path), path);
    if (path !== '/') assert.equal(canonicalPath(path + '/'), path);
  }
  for (const path of ['admin', '/booking//', '/studio/./', '/assets/../', '/foo bar', '/a%20b']) {
    assert.equal(canonicalPath(path), null);
  }
  for (const path of ['/admin', '/admin/', '/admin/client.js', '/api/admin', '/api/admin/session']) {
    assert.equal(adminResource(path), true);
  }
  assert.equal(adminResource('/api/workshops'), false);
  const check = (path, raw, headers = {}) => checkRouteInput(path, new URLSearchParams(raw), raw, headers);
  check('/booking', 'workshop=wheel');
  check('/api/admin/bookings', 'page=1&status=new');
  for (const [path, query] of [['/booking', 'workshop=wheel&workshop=glazing'], ['/admin', 'page=2'],
    ['/healthz', 'format=html'], ['/api/admin/bookings', 'page=1&']]) {
    assert.throws(() => check(path, query), { status: 400 });
  }
  assert.throws(() => check('/api/bookings', '', { 'x-method-override': ['POST'] }), { status: 400 });
});

test('only registered API paths resolve and browser metadata must agree with fetch', () => {
  for (const path of ['/api/unknown', '/api/admin/bookings/{id}', '/api/admin/bookings/123', '/api/admin/bookings/0123456789abcdef/other']) {
    assert.equal(resolveApiRoute(path), undefined);
  }
  assert.ok(apiFetchAllowed({}));
  for (const mode of ['same-origin', 'cors']) {
    assert.ok(apiFetchAllowed({ 'sec-fetch-mode': [mode], 'sec-fetch-dest': ['empty'] }));
  }
  for (const headers of [{ 'sec-fetch-mode': ['navigate'] }, { 'sec-fetch-dest': ['image'] },
    { 'sec-fetch-mode': ['cors', 'cors'] }, { 'sec-fetch-dest': ['empty', 'document'] }]) {
    assert.equal(apiFetchAllowed(headers), false);
  }
});

test('API returns only the documented scalar fields, including inside arrays and counters', () => {
  const extra = { internal: 'private', toJSON: () => ({ internal: 'private' }) };
  const id = '0123456789abcdef';
  const item = { id, status: 'new', version: 1, guests: 1, workshop: 'Лепка', createdAt: 123 };
  const counts = { new: 1, confirmed: 0, declined: 0 };
  const page = { bookings: [item], counts, total: 1, page: 1, pageSize: 20, remainingMs: 1000, contactMode: 'offline' };
  const projected = responseBody('listBookings', { ...page, ...extra, counts: { ...counts, ...extra },
    bookings: [{ ...item, ...extra, email: 'local@example.invalid' }] });
  assert.deepEqual(JSON.parse(JSON.stringify(projected)), page);
  assert.deepEqual(responseBody('createBooking', { ...item, ...extra }), { id, status: 'new' });
  assert.deepEqual(responseBody('updateBookingStatus', { ...item, ...extra }), { id, status: 'new', version: 1 });
  const workshop = { slug: 'wheel', title: 'Круг', description: 'Мастер-класс', duration: 120, price: 75 };
  assert.deepEqual(responseBody('listWorkshops', { workshops: [{ ...workshop, ...extra }] }), { workshops: [workshop] });
  assert.throws(() => responseBody('getAdminSession', { username: 'test' }));
  assert.throws(() => responseBody('listBookings', { ...page, bookings: [{ ...item, workshop: extra }] }));
  assert.throws(() => responseBody('listBookings', { ...page, bookings: Array(21).fill(item) }));
  assert.throws(() => responseBody('unknown', extra));
});

test('contact responses default to offline mode and never fall back to plaintext', async () => {
  const contact = { name: 'Тест', email: 'local@example.invalid', comment: '' };
  const operation = 'releaseBookingContact';
  assert.throws(() => responseBody(operation, contact));
  assert.throws(() => responseBody(operation, { envelope: 'text' }, true));
  const id = '0123456789abcdef';
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const envelope = await encryptForRecipient({ key: publicKey, id: fingerprint(publicKey) }, { ...contact, id });
  assert.deepEqual(responseBody(operation, { ...contact, envelope }, true, id), { envelope });
  assert.throws(() => responseBody(operation, { envelope }, true, '0000000000000000'));
  assert.deepEqual(responseBody(operation, { ...contact, envelope }, false), contact);
});

test('browser API calls preserve the origin without forwarding a page path or following redirects', async () => {
  const common = readFileSync(new URL('../src/client-common.js', import.meta.url), 'utf8');
  const calls = [];
  const context = {
    AbortSignal, fetch: async (path, options) => {
      calls.push({ path, options });
      return new Response(null, { status: 204 });
    },
  };
  runInNewContext(common, context);
  for (const method of ['GET', 'POST', 'PATCH']) await context.request('/api/example', { method });
  assert.equal(calls.length, 3);
  for (const { options } of calls) {
    assert.equal(options.referrerPolicy, 'strict-origin');
    assert.equal(options.mode, 'same-origin');
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
  }
});

test('browser forms enable submission only after their required features are available', () => {
  const common = readFileSync(new URL('../src/client-common.js', import.meta.url), 'utf8');
  function simulate(id, secure, dialog) {
    const button = { disabled: true };
    const feedback = { hidden: true, classList: { toggle() {} } };
    const form = { querySelector: () => button, addEventListener() {} };
    const context = {
      window: { isSecureContext: secure }, fetch, FormData, AbortSignal,
      HTMLDialogElement: dialog ? class { showModal() {} } : undefined,
      document: { getElementById: name => name === id ? form : feedback },
    };
    runInNewContext(common, context);
    context.bindForm(id, 'feedback', () => {});
    assert.equal(button.disabled, !feedback.hidden);
    return !button.disabled;
  }
  assert.equal(simulate('booking-form', true, false), true);
  assert.equal(simulate('booking-form', false, false), false);
  assert.equal(simulate('login-form', true, false), false);
  assert.equal(simulate('login-form', true, true), true);
});

test('VERIX SDK is pinned and restricted to the deployed homepage', () => {
  assert.equal(verixEnabled({ production: true, verixSdkEnabled: true }), true);
  assert.equal(verixEnabled({ production: false, verixSdkEnabled: true }), false);
  assert.equal(verixEnabled({ production: true, verixSdkEnabled: false }), false);
  assert.equal(loadConfig({}).verixSdkEnabled, false);
  assert.throws(() => loadConfig({ VERIX_SDK_ENABLED: '1' }), /VERIX_SDK_ENABLED/);
  assert.throws(() => loadConfig({ VERIX_SDK_ENABLED: 'yes' }), /VERIX_SDK_ENABLED/);
  const page = home([], true);
  const tag = `<script src="${verixSdk.path}" data-site-id="${verixSdk.siteId}" data-domain="${verixSdk.siteDomain}" data-config-url="${verixSdk.configUrl}" integrity="${verixSdk.integrity}" crossorigin="anonymous" referrerpolicy="no-referrer" defer></script>`;
  assert.ok(page.includes(tag + '\n</body>'));
  for (const other of [home([]), booking([], null, 'test'), admin(null, 'test'), catalog([]), studio()]) {
    assert.ok(!other.includes(verixSdk.path));
  }
  assert.ok(privacy(true).includes('сервису VERIX'));
  assert.ok(!privacy().includes('сервису VERIX'));
  const publicPolicy = scriptPolicy(appScript, true);
  assert.ok(publicPolicy.includes(`script-src '${appScript.integrity}' '${verixSdk.integrity}';`));
  assert.ok(publicPolicy.includes(`connect-src 'self' ${verixSdk.configUrl};`));
  for (const policy of [scriptPolicy(appScript), scriptPolicy(adminScript)]) {
    assert.ok(!policy.includes('weedooo.ru'));
    assert.ok(!policy.includes(verixSdk.integrity));
  }
});

test('logout clears the panel before navigation and tolerates later page lifecycle events', async () => {
  const source = readFileSync(new URL('../src/client-admin.js', import.meta.url), 'utf8');
  const handlers = {};
  const listen = (event, fn) => { handlers[event] = fn; };
  const input = { value: 'sample' };
  let attached = true;
  let resets = 0;
  let destination;
  const root = {
    dataset: { csrf: 'sample' }, querySelectorAll: () => [],
    replaceChildren() { attached = false; },
  };
  const document = {
    hidden: true, addEventListener: listen,
    getElementById(id) {
      if (!attached || id === 'dashboard') return null;
      if (id === 'password-form') return { reset() { resets++; } };
      if (id === 'action-dialog') return { querySelector: () => input };
      if (id === 'logout') return { addEventListener: listen };
      return { addEventListener() {}, replaceChildren() {} };
    },
  };
  const context = {
    document, window: { addEventListener: listen }, clearTimeout,
    bindForm() {}, request: async () => {}, location: { replace(path) { destination = path; } },
  };
  runInNewContext(source, context);
  context.initDashboard(root);
  await handlers.click();
  assert.equal(destination, '/admin');
  assert.equal(attached, false);
  assert.equal(input.value, '');
  handlers.visibilitychange();
  handlers.pagehide();
  assert.equal(resets, 1);
  assert.equal(root.dataset.csrf, undefined);
});

test('work limits are independent, bounded per network and release each slot only once', () => {
  const booking = createConcurrencyLimiter(1, 2);
  const admin = createConcurrencyLimiter(1, 1);
  const first = booking('2001:db8::1');
  assert.equal(booking('2001:db8::2'), null);
  const second = booking('192.0.2.1');
  assert.equal(booking('192.0.2.2'), null);
  const privateSlot = admin('127.0.0.1');
  first();
  first();
  const third = booking('192.0.2.2');
  assert.equal(booking('192.0.2.3'), null);
  second();
  third();
  privateSlot();
});

test('flat input accepts punctuation and distinct keys, rejects ambiguous fields and parameters', () => {
  const shape = { types: { name: 'string', comment: 'string' }, required: [] };
  const decode = json => decodeObject(Buffer.from(json), shape);
  const item = { name: 'Тест', comment: 'Время: 15:00, "цитата": \\ и 🏺' };
  const result = decode(JSON.stringify(item));
  assert.equal(Object.getPrototypeOf(result), null);
  assert.deepEqual({ ...result }, item);
  assert.throws(() => decode('{"name":"A","n\\u0061me":"B"}'), { status: 400 });
  assert.throws(() => decode('{"name":"\\ud800"}'), { status: 422 });
  assert.throws(() => decode('{"comment":[]}'), { status: 422 });
  const check = value => checkApiQuery('/api/admin/bookings', new URLSearchParams(value));
  check('status=new&page=1');
  for (const value of ['status=', 'page=1&page=2', 'other=2']) {
    assert.throws(() => check(value), { status: 400 });
  }
});

test('JSON operations require exact scalar fields and unambiguous integer values', () => {
  for (const shape of Object.values(requestBodies)) {
    const body = Object.fromEntries(Object.entries(shape.types).map(([field, type]) =>
      [field, { string: 'example', integer: 1, boolean: true }[type]]));
    const decode = value => decodeObject(Buffer.from(JSON.stringify(value)), shape);
    assert.deepEqual({ ...decode(body) }, body);
    assert.throws(() => decode({ ...body, other: 'value' }), { status: 422 });
    for (const key of Object.keys(body)) {
      const { [key]: value, ...rest } = body;
      if (shape.required.includes(key)) assert.throws(() => decode(rest), { status: 422 });
      else assert.deepEqual({ ...decode(rest) }, rest);
      for (const wrong of [null, [], {}, typeof value === 'string' ? 1 : '1']) {
        assert.throws(() => decode({ ...body, [key]: wrong }), { status: 422 });
      }
    }
  }
  const read = number => decodeObject(Buffer.from(`{"version":${number},"code":"123456"}`), requestBodies.releaseBookingContact);
  assert.equal(read('9007199254740991').version, Number.MAX_SAFE_INTEGER);
  for (const value of ['9007199254740992', '1.0000000000000001', '1.5', '1e0']) {
    assert.throws(() => read(value), { status: 422 });
  }
});

test('body reads are bounded and release listeners after completion, cancellation and timeout', async () => {
  function fixture() {
    const req = new PassThrough();
    req.headers = { 'content-type': 'application/json' };
    req.headersDistinct = { 'content-type': ['application/json'] };
    const headers = {};
    const result = readJson(req, { setHeader: (k, v) => { headers[k] = v; } },
      { types: { name: 'string' }, required: ['name'] }, 50);
    return { req, headers, result };
  }
  const complete = fixture();
  complete.req.write('{"na');
  complete.req.end('me":"Test"}');
  assert.deepEqual({ ...await complete.result }, { name: 'Test' });
  const cancelled = fixture();
  cancelled.req.destroy();
  await assert.rejects(cancelled.result, { status: 400 });
  const timeout = fixture();
  await assert.rejects(timeout.result, { status: 408 });
  assert.equal(timeout.headers.Connection, 'close');
  for (const { req } of [complete, cancelled, timeout]) {
    assert.equal(req.listenerCount('data'), 0);
    assert.equal(req.listenerCount('close'), 0);
    req.destroy();
  }
});

test('monitor counts completions and disconnects once across minute boundaries', () => {
  let time = 0;
  const meter = createTrafficMeter(() => time);
  const closed = new EventEmitter();
  const finished = Object.assign(new EventEmitter(), { writableFinished: true, statusCode: 429 });
  meter.track(closed);
  meter.track(finished);
  closed.emit('close');
  time = 60000;
  const first = meter.snapshot();
  assert.equal(first.active, 1);
  assert.equal(first.aborted, 1);
  assert.equal(first.peakActive, 2);
  finished.emit('finish');
  finished.emit('close');
  const second = meter.snapshot();
  assert.deepEqual(second.responses, { '4xx': 1 });
  assert.equal(second.active, 0);
  assert.equal(second.throttled, 1);
  assert.equal(second.aborted, 0);
  assert.equal(second.slow, 1);
  for (const statusCode of [400, 413, 415, 422]) {
    const invalid = Object.assign(new EventEmitter(), { writableFinished: true, statusCode });
    meter.track(invalid);
    invalid.emit('finish');
  }
  const third = meter.snapshot();
  assert.equal(third.invalidInput, 4);
  assert.equal(third.throttled, 0);
});

test('watch checks public content, rejects errors and emits only fixed metadata', async () => {
  const origin = new URL('https://studio.example.com');
  const fetchPage = async (url, options) => {
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    const headers = { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
    if (url.pathname === '/healthz') return Response.json({ status: 'ok' }, { headers });
    if (url.pathname === '/api/workshops') return Response.json({ workshops: [{ slug: 'wheel', title: 'Test' }] }, { headers });
    if (url.pathname === '/booking') return new Response(booking([], null, 'test'), { headers: {
      ...headers, 'Content-Type': 'text/html', 'Content-Security-Policy': `script-src '${appScript.integrity}'`,
    } });
    const asset = assets.get(url.pathname);
    if (asset) return new Response(asset.body, { headers: { ...headers, 'Content-Type': asset.type, 'Cache-Control': 'public' } });
    return new Response('', { status: 404, headers });
  };
  const result = await checkPublicPages(origin, fetchPage);
  assert.deepEqual(result.map(r => r.path), ['/healthz', '/api/workshops', '/booking', stylesheet.path, appScript.path, '/admin', '/api/admin/session']);
  assert.ok(result.every(r => r.ok));
  for (const entry of result) assert.deepEqual(Object.keys(entry), ['path', 'ok', 'ms']);
  const invalid = await checkPublicPages(origin, async (url, options) => {
    if (url.pathname === '/healthz') throw new Error('offline');
    const { headers } = await fetchPage(url, options);
    if (url.pathname === '/booking') return new Response(' '.repeat(65537), { headers });
    if (url.pathname === '/admin') return new Response('', { status: 200, headers });
    if (url.pathname === '/api/admin/session') {
      headers.set('Set-Cookie', 'test=1');
      return new Response('', { status: 404, headers });
    }
    return new Response('{"workshops":[]}', { headers });
  });
  assert.ok(invalid.every(r => !r.ok));
});
