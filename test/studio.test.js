import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { chmod, chown, cp, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Secret, TOTP } from 'otpauth';
import Ajv2020 from 'ajv/dist/2020.js';
import { parse as parseYaml } from 'yaml';
import { apiMethods, resolveApiRoute } from '../src/api-routes.js';
import { appScript, stylesheet } from '../src/assets.js';
import { requestBodies } from '../src/api-input.js';
import { canonicalIp, loadConfig, requireUnprivileged } from '../src/config.js';
import { existingApproval, cookie, getOtpKey, provisionAdmin } from '../src/auth.js';
import { openDatabase, privateDir } from '../src/db.js';
import { loadTls } from '../src/tls.js';
import { ageArmorHeader, loadRecipient } from '../src/contacts.js';
import { adminLookup, scopedRef } from '../src/secrets.js';
import { decryptContact, generateHybridRecipient, generateRecipient } from '../offline/contacts.js';

const contract = parseYaml(readFileSync(new URL('../openapi.yaml', import.meta.url), 'utf8'));
const ajv = new Ajv2020({ strictSchema: false, validateFormats: false });
const responseValidators = new WeakMap();

async function contractResponse(response, method, path, status) {
  const label = `${method} ${path} → ${status}`;
  assert.equal(response.status, status, label);
  const operation = contract.paths[path]?.[method.toLowerCase()];
  const declared = operation?.responses[status];
  assert.ok(declared, `${label} is missing from OpenAPI`);

  const name = declared.$ref?.match(/^#\/components\/responses\/([^/]+)$/)?.[1];
  const definition = declared.$ref ? contract.components.responses[name] : declared;
  assert.ok(definition, `${label} has an unresolved response reference`);
  const schema = definition.content?.['application/json']?.schema;
  if (!schema) {
    assert.equal(status, 204, `${label} has no documented JSON schema`);
    assert.equal(await response.text(), '', label);
    return;
  }
  assert.match(response.headers.get('content-type'), /^application\/json(?:;|$)/, label);
  let validate = responseValidators.get(schema);
  if (!validate) {
    validate = ajv.compile({ ...schema, components: contract.components });
    responseValidators.set(schema, validate);
  }
  const value = await response.json();
  assert.ok(validate(value), `${label}: ${ajv.errorsText(validate.errors)}`);
  return value;
}

// Wait for real authenticator steps. Keep some margin for requests near a boundary.
function actionCodes(otp) {
  let previous = -1;
  return async () => {
    for (;;) {
      const now = Date.now();
      const step = Math.floor(now / 30000);
      const remaining = 30000 - now % 30000;
      if (step > previous && remaining >= 6000) {
        previous = step;
        return otp.generate({ timestamp: now });
      }
      await delay(remaining + 100);
    }
  };
}

test('OpenAPI lists every HTTP API route and its primary methods', () => {
  const httpMethods = ['get', 'post', 'put', 'patch', 'delete'];
  assert.deepEqual(Object.keys(contract.paths).sort(), [...apiMethods.keys()].sort());
  for (const [path, allow] of apiMethods) {
    const documented = Object.keys(contract.paths[path]).filter(method => httpMethods.includes(method)).sort();
    const implemented = allow.split(', ').filter(method => method !== 'HEAD').map(method => method.toLowerCase()).sort();
    assert.deepEqual(documented, implemented, path);
    const route = resolveApiRoute(path.replace('{id}', '0123456789abcdef'));
    assert.equal(route.method.toLowerCase(), implemented[0]);
    assert.equal(route.operation, contract.paths[path][implemented[0]].operationId);
    assert.equal(route.id, path.includes('{id}') ? '0123456789abcdef' : undefined);
  }
});

test('every JSON operation uses the fields and scalar types declared in OpenAPI', () => {
  const expected = {};
  for (const path of Object.values(contract.paths)) {
    for (const operation of Object.values(path)) {
      if (!operation.requestBody) continue;
      const schema = operation.requestBody.content['application/json'].schema;
      assert.equal(schema.additionalProperties, false);
      const types = {};
      for (const [field, property] of Object.entries(schema.properties)) {
        const definition = property.$ref ? contract.components.schemas[property.$ref.split('/').at(-1)] : property;
        types[field] = definition.type ?? typeof definition.const;
      }
      expected[operation.operationId] = { required: schema.required, types };
    }
  }
  assert.deepEqual(requestBodies, expected);
});

async function availablePort() {
  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  listener.close();
  await once(listener, 'close');
  return port;
}

test('admin IP is an exact canonical address and production rejects unsafe configuration', () => {
  assert.equal(canonicalIp('::ffff:127.0.0.1'), '127.0.0.1');
  assert.equal(canonicalIp('2001:0DB8:0:0:0:0:0:1'), '2001:db8::1');
  assert.equal(canonicalIp('203.0.113.0/24'), null);
  assert.throws(() => loadConfig({ APP_MODE: 'production' }));
  assert.throws(() => loadConfig({ APP_ORIGIN: 'http://0.0.0.0:3000' }));
  assert.throws(() => loadConfig({ ADMIN_IP: '203.0.113.2' }));
  const production = { APP_MODE: 'production', APP_ORIGIN: 'https://studio.example.com',
    ADMIN_TLS_CA_FILE: join(tmpdir(), 'admin.pem'), ADMIN_TLS_CERT_SHA256: 'a'.repeat(64),
    CONTACTS_PUBLIC_KEY_FILE: join(tmpdir(), 'contacts.pem'), CONTACTS_PUBLIC_KEY_SHA256: 'b'.repeat(64),
    TLS_CERT_FILE: join(tmpdir(), 'cert'), TLS_KEY_FILE: join(tmpdir(), 'key'), OTP_ENCRYPTION_KEY: 'aa'.repeat(32) };
  assert.throws(() => loadConfig({ ...production, ADMIN_IP: '::ffff:127.0.0.1' }));
  const config = loadConfig({ ...production, ADMIN_IP: '203.0.113.2' });
  assert.equal(config.adminIp, '203.0.113.2');
  for (const name of ['TLS_CERT_FILE', 'TLS_KEY_FILE', 'ADMIN_TLS_CERT_FILE', 'ADMIN_TLS_KEY_FILE']) {
    assert.throws(() => loadConfig({ ...production, ADMIN_IP: '203.0.113.2',
      ADMIN_TLS_CERT_FILE: production.TLS_CERT_FILE, ADMIN_TLS_KEY_FILE: production.TLS_KEY_FILE,
      [name]: resolve('src', 'fixture.pem') }), /вне репозитория/);
  }
  for (const value of ['*', 'null', 'https://catalog.example.com/catalog', 'http://catalog.example.com']) {
    assert.throws(() => loadConfig({ ...production, ADMIN_IP: '203.0.113.2', CATALOG_CORS_ORIGINS: value }),
      /CATALOG_CORS_ORIGINS/);
  }
  assert.throws(() => loadConfig({ ...production, ADMIN_IP: '203.0.113.2', ADMIN_TLS_CA_FILE: '' }), /ADMIN_TLS_CA_FILE/);
  assert.throws(() => loadConfig({ ...production, ADMIN_IP: '203.0.113.2', CONTACTS_PUBLIC_KEY_FILE: '' }), /CONTACTS_PUBLIC_KEY_FILE/);
  assert.throws(() => loadConfig({ ...production, ADMIN_IP: '203.0.113.2', ADMIN_TLS_CERT_SHA256: 'bad' }), /ADMIN_TLS_CERT_SHA256/);
  assert.throws(() => requireUnprivileged(config, 0), /непривилегированной/);
  assert.doesNotThrow(() => requireUnprivileged(config, 1000));
  assert.doesNotThrow(() => requireUnprivileged(loadConfig({}), 0));
});

describe('booking workflows', { concurrency: true }, () => {
  test('visitor booking to authenticated admin status change', { timeout: 150000 }, t => bookingFlow(t, false));
  test('offline contact access and status changes', { timeout: 180000 }, t => bookingFlow(t, true));
});

async function bookingFlow(t, offline) {
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-test-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  const origin = `http://127.0.0.1:${await availablePort()}`;
  const catalogOrigin = 'https://catalog.example.com';
  const env = { ...process.env, APP_MODE: 'local', APP_ORIGIN: origin, APP_DATA_DIR: join(directory, 'storage'),
    ADMIN_IP: '', CATALOG_CORS_ORIGINS: offline ? '' : catalogOrigin };
  const keys = offline ? await generateHybridRecipient() : null;
  env.CONTACTS_PUBLIC_KEY_FILE = offline ? join(directory, 'contacts-public.age.pub') : '';
  env.CONTACTS_PUBLIC_KEY_SHA256 = keys?.id ?? '';
  env.CONTACTS_REQUIRE_PQ = offline ? '1' : '0';
  if (offline) await writeFile(env.CONTACTS_PUBLIC_KEY_FILE, keys.publicKey);
  const config = loadConfig(env);
  const key = getOtpKey(config);
  const { db: database, vault } = await openDatabase(config.dataDir, key);
  const credentials = await provisionAdmin(database, key, 'test-admin', false, offline ? vault.trafficKey : null);
  if (offline) {
    const source = scopedRef(vault.trafficKey, 'booking-source', '127.0.0.1');
    const insert = database.prepare('INSERT INTO booking_sources (source, created_at) VALUES (?, ?)');
    for (let i = 0; i < 119; i++) insert.run(source, Date.now() - 12 * 3600000);
  }
  database.close();

  const server = spawn(process.execPath, ['src/server.js'], { env, windowsHide: true });
  let diagnostics = '';
  let auditOutput = '';
  server.stderr.on('data', chunk => { diagnostics += chunk; });
  server.stdout.on('data', chunk => { auditOutput += chunk; });
  try {
    await Promise.race([
      once(server.stdout, 'data'),
      once(server, 'exit').then(() => { throw new Error(diagnostics || 'Server stopped before listening'); }),
    ]);
    const request = (path, params) => fetch(`${origin}${path}`, params);
    const formHeaders = async path => {
      const response = await request(path);
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      const cookie = response.headers.get('set-cookie');
      assert.match(cookie, /HttpOnly; SameSite=Strict; Path=\//);
      const markup = await response.text();
      const [, csrf] = markup.match(/name="csrf_token" value="(\d{13}\.[A-Za-z0-9_-]{43})"/);
      return { Cookie: cookie.split(';')[0], 'X-CSRF-Token': csrf };
    };
    const bookingForm = await formHeaders('/booking');
    const loginForm = await formHeaders('/admin');
    const write = (method, body, headers = bookingForm) => ({ method, body: JSON.stringify(body),
      headers: { Origin: origin, 'Content-Type': 'application/json', ...headers } });

    const scripts = new Map();
    for (const src of ['/assets/app.js', appScript.path, '/admin/client.js']) {
      const script = await request(src);
      assert.equal(script.status, 200);
      const body = await script.text();
      assert.equal(body.includes('/api/admin/login'), src === '/admin/client.js');
      scripts.set(src, `sha384-${createHash('sha384').update(body).digest('base64')}`);
    }
    assert.equal(scripts.get('/assets/app.js'), scripts.get(appScript.path));
    const styleResponse = await request(stylesheet.path);
    assert.match(styleResponse.headers.get('cache-control'), /immutable/);
    const css = await styleResponse.arrayBuffer();
    const styleHash = 'sha384-' + createHash('sha384').update(Buffer.from(css)).digest('base64');
    for (const path of ['/', '/workshops', '/studio', '/booking', '/privacy', '/admin']) {
      const response = await request(path);
      assert.equal(response.status, 200, path);
      const src = path === '/admin' ? '/admin/client.js' : appScript.path;
      const hash = scripts.get(src);
      const policy = response.headers.get('content-security-policy');
      assert.equal(policy.split('; ').find(directive => directive.startsWith('script-src ')), `script-src '${hash}'`);
      assert.match(policy, /frame-ancestors 'none'/);
      assert.match(policy, /script-src-attr 'none'/);
      assert.match(policy, /style-src-attr 'none'/);
      assert.match(policy, /require-trusted-types-for 'script'/);
      assert.match(policy, /trusted-types 'none'/);
      const page = await response.text();
      assert.ok(page.includes(`<link rel="stylesheet" href="${stylesheet.path}" integrity="${styleHash}">`));
      assert.match(page, /<html lang="ru">/);
      if (path === '/privacy') {
        assert.match(page, /заявки старше 90 дней вместе с историей статусов/);
        assert.doesNotMatch(page, /до 30 дней/);
      }
      if (path === '/booking') assert.match(page, /вымышленные имя и адрес почты/);
      if (path === '/booking' || path === '/admin') assert.match(page, /type="submit" disabled/);
      assert.ok(page.includes(`<script type="module" src="${src}" integrity="${hash}"></script>`));
    }
    assert.equal((await request('/admin', { headers: { 'Sec-Fetch-Site': 'none' } })).status, 200);
    const catalog = await contractResponse(await request('/api/workshops'), 'GET', '/api/workshops', 200);
    assert.equal(catalog.workshops.length, 3);
    await contractResponse(await request('/api/workshops?extra=yes'), 'GET', '/api/workshops', 400);
    const head = await request('/api/workshops', { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
    assert.equal((await request('/api/workshops', { method: 'OPTIONS' })).headers.get('allow'), 'GET, HEAD');
    const externalCatalog = await request('/api/workshops', { headers: { Origin: catalogOrigin } });
    assert.equal(externalCatalog.headers.get('access-control-allow-origin'), offline ? null : catalogOrigin);
    assert.equal(externalCatalog.headers.has('access-control-allow-credentials'), false);
    if (!offline) {
      for (const [path, allow] of apiMethods) {
        const address = path.replace('{id}', '0000000000000001');
        const response = await request(address, { method: 'OPTIONS' });
        assert.equal(response.status, 204, address);
        assert.equal(response.headers.get('allow'), allow, address);
      }
      assert.match(externalCatalog.headers.get('vary'), /\bOrigin\b/);
      const preflightHeaders = { Origin: catalogOrigin, 'Access-Control-Request-Method': 'HEAD' };
      const catalogPreflight = await request('/api/workshops', { method: 'OPTIONS', headers: preflightHeaders });
      assert.equal(catalogPreflight.status, 204);
      assert.equal(catalogPreflight.headers.get('access-control-allow-origin'), catalogOrigin);
      assert.equal(catalogPreflight.headers.get('access-control-allow-methods'), 'GET, HEAD');
      const denied = [
        await request('/api/workshops', { headers: { Origin: 'https://other.example.com' } }),
        await request('/api/workshops', { method: 'OPTIONS',
          headers: { ...preflightHeaders, 'Access-Control-Request-Method': 'POST' } }),
        await request('/api/workshops', { method: 'OPTIONS',
          headers: { ...preflightHeaders, 'Access-Control-Request-Headers': 'Authorization' } }),
        await request('/api/bookings', { method: 'OPTIONS', headers: preflightHeaders }),
        await request('/api/admin/bookings', { headers: { Origin: catalogOrigin } }),
      ];
      for (const response of denied) assert.equal(response.headers.has('access-control-allow-origin'), false);
    }
    assert.deepEqual(await contractResponse(await request('/healthz'), 'GET', '/healthz', 200), { status: 'ok' });
    await contractResponse(await request('/healthz?format=html'), 'GET', '/healthz', 400);
    assert.match(await (await request('/.well-known/security.txt')).text(), /Contact: https:/);
    assert.equal((await request('/booking/?workshop=wheel', { redirect: 'manual' })).headers.get('location'), origin + '/booking?workshop=wheel');
    const icon = await request('/favicon.ico');
    assert.equal(icon.status, 200);
    assert.equal((await request('/favicon.ico', { headers: { 'If-None-Match': icon.headers.get('etag') } })).status, 304);
    const getWithBody = await new Promise((resolve, reject) => {
      const req = http.request(`${origin}/api/workshops`, { headers: { 'Content-Length': '2' } }, response => {
        response.resume();
        resolve(response.statusCode);
      });
      req.once('error', reject);
      req.end('{}');
    });
    assert.equal(getWithBody, 400);
    assert.equal((await request('/admin', { headers: { 'X-Forwarded-For': '127.0.0.1' } })).status, 404);
    assert.equal((await request('/api/admin/login', write('POST', {}, { Forwarded: 'for=127.0.0.1' }))).status, 404);
    assert.equal((await request('/api/admin/session')).status, 401);
    assert.equal((await request('/api/admin/bookings')).status, 401);
    for (const site of ['same-site', 'cross-site']) {
      const headers = { 'Sec-Fetch-Site': site };
      const privatePage = await request('/admin', { headers });
      assert.equal(privatePage.status, 404);
      assert.equal(privatePage.headers.has('set-cookie'), false);
      assert.equal((await request('/api/admin/session', { headers })).status, 404);
    }
    for (const path of ['/studio.sqlite', '/otp.key', '/.env', '/assets/studio.sqlite']) {
      assert.equal((await request(path)).status, 404, path);
    }

    const booking = { workshop: 'wheel', name: 'Посетитель', email: "visitor.o'connor@example.invalid", guests: 2, comment: 'Суббота', consent: true };
    const anotherForm = await formHeaders('/booking');
    await contractResponse(await request('/api/bookings', write('POST', booking, {})), 'POST', '/api/bookings', 403);
    assert.equal((await request('/api/bookings', write('POST', booking, { Cookie: bookingForm.Cookie }))).status, 403);
    assert.equal((await request('/api/bookings', write('POST', booking, { ...bookingForm, Cookie: anotherForm.Cookie }))).status, 403);
    const revisited = await request('/booking?workshop=unknown-class', { headers: { Cookie: bookingForm.Cookie } });
    assert.equal(revisited.headers.has('set-cookie'), false);
    const markup = await revisited.text();
    assert.match(markup, /name="csrf_token" value="\d{13}\.[A-Za-z0-9_-]{43}"/);
    assert.match(markup, /class="booking-trap"/);
    assert.equal(markup.includes('unknown-class'), false);
    const wrongOrigin = await request('/api/bookings', write('POST', booking, { ...bookingForm, Origin: 'https://example.com' }));
    assert.equal(wrongOrigin.status, 403);
    const crossSite = await request('/api/bookings', write('POST', booking, { ...bookingForm, 'Sec-Fetch-Site': 'cross-site' }));
    assert.equal(crossSite.status, 403);
    const preflight = await request('/api/bookings', { method: 'OPTIONS', headers: {
      Origin: 'https://example.com', 'Access-Control-Request-Method': 'POST',
    } });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.has('access-control-allow-origin'), false);
    assert.equal((await request('/api/bookings', write('POST', booking, anotherForm))).status, 403);
    const age = Date.now() - Number(bookingForm['X-CSRF-Token'].split('.')[0]);
    await delay(Math.max(0, 1550 - age));
    assert.equal((await request('/api/bookings', write('POST', { ...booking, website: 'filled' }))).status, 422);
    if (!offline) {
      assert.equal((await request('/api/bookings', write('POST', { ...booking, name: 'Имя\u202e' }))).status, 422);
    }
    assert.equal((await request('/api/bookings', write('POST', { ...booking, comment: 'x'.repeat(4100) }))).status, 413);
    const encodedForm = await request('/api/bookings', { method: 'POST', headers: {
      ...bookingForm, Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded',
    }, body: new URLSearchParams(booking) });
    assert.equal(encodedForm.status, 415);
    const invalidJson = await request('/api/bookings', { method: 'POST', headers: { ...bookingForm, Origin: origin,
      'Content-Type': 'application/json' }, body: '{' });
    assert.equal(invalidJson.status, 400);
    const streamed = new ReadableStream({ start(controller) {
      controller.enqueue(new TextEncoder().encode(JSON.stringify({ ...booking, comment: 'x'.repeat(4100) })));
      controller.close();
    } });
    assert.equal((await request('/api/bookings', { method: 'POST', duplex: 'half', body: streamed,
      headers: { ...bookingForm, Origin: origin, 'Content-Type': 'application/json' } })).status, 413);
    const [created, repeated] = await Promise.all([
      request('/api/bookings', write('POST', booking)),
      ...(offline ? [request('/api/bookings', write('POST', booking))] : []),
    ]);
    const { id, status } = await contractResponse(created, 'POST', '/api/bookings', 201);
    assert.match(id, /^[a-f0-9]{16}$/);
    assert.equal(status, 'new');
    assert.equal((await request('/api/bookings')).status, 405);
    assert.equal((await readFile(join(config.dataDir, 'studio.sqlite'))).includes(Buffer.from(booking.email)), false);

    if (offline) {
      assert.equal(repeated.status, 201);
      assert.deepEqual(await repeated.json(), { id, status: 'new' });
      const quota = await request('/api/bookings', write('POST', { ...booking, guests: 3 }));
      assert.equal(quota.status, 429);
      assert.ok(Number(quota.headers.get('retry-after')) > 11 * 3600);
    }
    if (!offline) {
      const lock = new DatabaseSync(join(config.dataDir, 'studio.sqlite'));
      try {
        lock.exec('BEGIN IMMEDIATE');
        const busy = await request('/api/bookings', write('POST', booking));
        assert.equal(busy.status, 503);
        assert.equal(busy.headers.get('retry-after'), '1');
      } finally {
        lock.exec('ROLLBACK');
        lock.close();
      }
    }
    const tooMany = await request('/api/bookings', write('POST', booking));
    assert.equal(tooMany.status, 429);
    assert.match(tooMany.headers.get('retry-after'), /^[1-9][0-9]*$/);

    const otp = new TOTP({ secret: Secret.fromBase32(credentials.otpSecret) });
    const nextCode = actionCodes(otp);
    const code = offline ? credentials.recoveryCodes[0] : await nextCode();
    const login = { username: 'test-admin', password: credentials.password, code };
    assert.equal((await request('/api/admin/login', write('POST', login, {}))).status, 403);
    assert.equal((await request('/api/admin/login', write('POST', login, {
      ...loginForm, 'X-CSRF-Token': bookingForm['X-CSRF-Token'],
    }))).status, 403);
    await contractResponse(await request('/api/admin/login', write('POST', { ...login, remember: true }, loginForm)),
      'POST', '/api/admin/login', 422);
    if (!offline) {
      assert.equal((await request('/api/admin/login', write('POST', { ...login, password: 'wrong-password' }, loginForm))).status, 401);
    }
    const loggedIn = await request('/api/admin/login', write('POST', login, loginForm));
    await contractResponse(loggedIn, 'POST', '/api/admin/login', 204);
    const rawCookie = loggedIn.headers.get('set-cookie');
    assert.match(rawCookie, /HttpOnly; SameSite=Strict; Path=\//);
    assert.equal((await request('/api/admin/login', write('POST', login, loginForm))).status, 401);
    const Cookie = rawCookie.split(';')[0];
    const direct = (await readFile(join(config.dataDir, 'studio.sqlite')));
    assert.equal(direct.includes(Buffer.from(Cookie.split('=')[1])), false);
    assert.equal(direct.includes(Buffer.from(credentials.password)), false);
    assert.equal(direct.includes(Buffer.from(credentials.otpSecret)), false);
    assert.equal(direct.includes(Buffer.from(login.username)), false);
    const session = await request('/api/admin/session', { headers: { Cookie } });
    const { csrf, remainingMs, username } = await contractResponse(session, 'GET', '/api/admin/session', 200);
    assert.equal(username, login.username);
    assert.ok(remainingMs > 0 && remainingMs <= 600000);
    assert.match(csrf, /^[A-Za-z0-9_-]{43}$/);
    const antiCsrf = { Cookie, 'X-CSRF-Token': csrf };
    if (!offline) {
      for (const extra of [{ 'Sec-Fetch-Dest': 'document' }, { Origin: catalogOrigin }]) {
        const blocked = await request('/api/admin/session', { headers: { Cookie, ...extra } });
        await contractResponse(blocked, 'GET', '/api/admin/session', 404);
      }
      const sameOrigin = { Cookie, Origin: origin, 'Sec-Fetch-Dest': 'empty', 'Sec-Fetch-Site': 'same-origin' };
      await contractResponse(await request('/api/admin/session', { headers: sameOrigin }), 'GET', '/api/admin/session', 200);
      const wrongMethod = await request('/api/admin/logout', { headers: sameOrigin });
      assert.equal(wrongMethod.status, 405);
      assert.equal(wrongMethod.headers.get('allow'), 'POST');
      const missing = await request('/api/admin/unknown', { headers: sameOrigin });
      assert.equal(missing.status, 404);
      assert.deepEqual(Object.keys(await missing.json()), ['error']);
    }

    await contractResponse(await request('/api/admin/bookings?page=1&page=2', { headers: { Cookie } }),
      'GET', '/api/admin/bookings', 400);
    const adminBookings = await request('/api/admin/bookings?status=new', { headers: { Cookie } });
    assert.equal(adminBookings.headers.get('cache-control'), 'no-store');
    const page = await contractResponse(adminBookings, 'GET', '/api/admin/bookings', 200);
    assert.ok(page.remainingMs > 0 && page.remainingMs <= 600000);
    assert.equal(page.counts.new, 1);
    assert.equal(page.contactMode, offline ? 'offline' : 'local');
    assert.deepEqual(Object.keys(page.bookings[0]).sort(), ['createdAt', 'guests', 'id', 'status', 'version', 'workshop']);

    const target = `/api/admin/bookings/${id}`;
    const reveal = target + '/contact';
    const view = { version: 1, code: await nextCode() };
    // Seed the one-minute read budget after waiting for the new TOTP step.
    const fixture = new DatabaseSync(join(config.dataDir, 'studio.sqlite'));
    try {
      const priorRead = fixture.prepare('INSERT INTO contact_reads (accessed_at) VALUES (?)');
      for (let i = 0; i < 9; i++) priorRead.run(Date.now());
    } finally { fixture.close(); }
    assert.equal((await request(reveal, write('POST', { version: 1 }, antiCsrf))).status, 422);
    assert.equal((await request(reveal, write('POST', view, {}))).status, 401);
    assert.equal((await request(reveal, write('POST', view, { Cookie }))).status, 403);
    assert.equal((await request(reveal, write('POST', view, { ...antiCsrf, Origin: 'https://example.com' }))).status, 403);
    const contact = await request(reveal, write('POST', view, antiCsrf));
    assert.equal(contact.headers.get('cache-control'), 'no-store');
    const data = await contractResponse(contact, 'POST', '/api/admin/bookings/{id}/contact', 200);
    if (offline) {
      assert.deepEqual(Object.keys(data), ['envelope']);
      assert.ok(data.envelope.startsWith(ageArmorHeader));
    }
    const opened = offline ? await decryptContact(data.envelope, id, keys.privateKey, keys.passphrase) : data;
    assert.deepEqual(opened, { name: booking.name, email: booking.email, comment: booking.comment });
    const limited = await request(reveal, write('POST', view, antiCsrf));
    await contractResponse(limited, 'POST', '/api/admin/bookings/{id}/contact', 429);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
    const update = { status: 'confirmed', version: page.bookings[0].version, code: await nextCode() };
    assert.equal((await request(target, write('PATCH', { ...update, code: view.code }, antiCsrf))).status, 403);
    assert.equal((await request(target, write('PATCH', update, { Cookie }))).status, 403);
    assert.equal((await request(target, write('PATCH', update, { Cookie, 'X-CSRF-Token': 'a'.repeat(43) }))).status, 403);
    assert.equal((await request(target, write('PATCH', update, { ...antiCsrf, Origin: 'https://example.com' }))).status, 403);
    await contractResponse(await request(target, write('PATCH', { ...update, guests: 4 }, antiCsrf)),
      'PATCH', '/api/admin/bookings/{id}', 422);
    const changed = await request(target, write('PATCH', update, antiCsrf));
    assert.deepEqual(await contractResponse(changed, 'PATCH', '/api/admin/bookings/{id}', 200),
      { id, status: 'confirmed', version: 2 });
    assert.equal((await request(reveal, write('POST', view, antiCsrf))).status, 409);
    assert.equal((await request(target, write('PATCH', update, antiCsrf))).status, 409);
    const confirmed = await request('/api/admin/bookings?status=confirmed', { headers: { Cookie } });
    assert.equal((await confirmed.json()).bookings[0].id, id);
    const passwordPath = '/api/admin/password';
    const passwordFixture = 'fixture-password-must-not-appear-in-logs';
    const invalidChange = { password: credentials.password, newPassword: passwordFixture, code, extra: true };
    await contractResponse(await request(passwordPath, write('POST', invalidChange, antiCsrf)), 'POST', passwordPath, 422);
    const endSession = offline ? '/api/admin/sessions/revoke' : '/api/admin/logout';
    await contractResponse(await request(endSession, write('POST', {}, antiCsrf)), 'POST', endSession, offline ? 422 : 400);
    if (offline) {
      await contractResponse(await request(endSession, write('POST', { code: update.code }, antiCsrf)), 'POST', endSession, 403);
    }
    const confirmation = offline ? { code: await nextCode() } : undefined;
    await contractResponse(await request(endSession, write('POST', confirmation, antiCsrf)), 'POST', endSession, 204);
    assert.equal((await request(passwordPath, write('POST', invalidChange, antiCsrf))).status, 401);
    assert.equal((await request('/api/admin/bookings', { headers: { Cookie } })).status, 401);
    assert.equal((await request(target, write('PATCH', update, antiCsrf))).status, 401);
    assert.equal((await request(reveal, write('POST', { version: 2 }, antiCsrf))).status, 401);
    if (offline) {
      const relogin = await request('/api/admin/login',
        write('POST', { ...login, code: credentials.recoveryCodes[1] }, loginForm));
      await contractResponse(relogin, 'POST', '/api/admin/login', 204);
      const freshCookie = relogin.headers.get('set-cookie').split(';')[0];
      const freshSession = await request('/api/admin/session', { headers: { Cookie: freshCookie } });
      const { csrf: freshCsrf } = await contractResponse(freshSession, 'GET', '/api/admin/session', 200);
      const changedPassword = await request(passwordPath,
        write('POST', { password: credentials.password, newPassword: passwordFixture, code: await nextCode() },
          { Cookie: freshCookie, 'X-CSRF-Token': freshCsrf }));
      await contractResponse(changedPassword, 'POST', passwordPath, 204);
      assert.equal((await request('/api/admin/session', { headers: { Cookie: freshCookie } })).status, 401);
      assert.equal(auditOutput.includes(freshCookie), false);
      assert.equal(auditOutput.includes(freshCsrf), false);
    }
    const auditEntries = auditOutput.split(/\r?\n/).filter(line => line.startsWith('{')).map(line => JSON.parse(line));
    const statusChange = auditEntries.filter(entry => entry.event === 'admin_booking_status_changed');
    assert.equal(auditEntries.filter(entry => entry.event === 'admin_contact_released').length, 1);
    if (offline) assert.equal(auditOutput.includes(data.envelope), false);
    assert.equal(statusChange.length, 1);
    assert.equal(statusChange[0].actorRef, adminLookup(key, login.username));
    assert.equal(statusChange[0].bookingId, id);
    assert.equal(statusChange[0].status, 'confirmed');
    for (const secret of [booking.email, login.username, credentials.password, credentials.otpSecret,
      passwordFixture, Cookie, csrf, ...credentials.recoveryCodes]) {
      assert.equal(auditOutput.includes(secret), false);
    }
    assert.equal(diagnostics, '');
  } finally {
    if (server.exitCode === null && server.signalCode === null) {
      server.kill();
      await once(server, 'exit');
    }
  }
}

function locateOpenSsl() {
  if (spawnSync('openssl', ['version'], { windowsHide: true }).status === 0) return 'openssl';
  if (process.platform !== 'win32') return null;
  const git = spawnSync('git', ['--exec-path'], { encoding: 'utf8', windowsHide: true });
  if (git.status !== 0) return null;
  const exe = resolve(git.stdout.trim(), '..', '..', '..', 'usr', 'bin', 'openssl.exe');
  return spawnSync(exe, ['version'], { windowsHide: true }).status === 0 ? exe : null;
}

test('a booking retry returns the saved ID after losing the response and restarting the server', { timeout: 60000 }, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-retry-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  const origin = `http://127.0.0.1:${await availablePort()}`;
  const data = join(directory, 'storage');
  const env = { ...process.env, APP_MODE: 'local', APP_ORIGIN: origin, APP_DATA_DIR: data, ADMIN_IP: '',
    CATALOG_CORS_ORIGINS: '', CONTACTS_PUBLIC_KEY_FILE: '', CONTACTS_PUBLIC_KEY_SHA256: '' };
  let server;
  const start = async () => {
    server = spawn(process.execPath, ['src/server.js'], { env, windowsHide: true });
    let diagnostics = '';
    server.stderr.on('data', chunk => { diagnostics += chunk; });
    await Promise.race([
      once(server.stdout, 'data'),
      once(server, 'exit').then(() => { throw new Error(diagnostics || 'Server stopped before listening'); }),
    ]);
  };
  const stop = async signal => {
    if (server?.exitCode !== null || server.signalCode !== null) return;
    const exited = once(server, 'exit');
    server.kill(signal);
    await exited;
  };
  const storedIds = () => {
    const db = new DatabaseSync(join(data, 'studio.sqlite'), { readOnly: true, defensive: true, allowExtension: false });
    try { return db.prepare('SELECT id FROM bookings').all().map(row => row.id); }
    finally { db.close(); }
  };

  let savedStatus;
  const relay = http.createServer((incoming, outgoing) => {
    const forward = http.request(origin + '/api/bookings', { method: incoming.method,
      headers: { ...incoming.headers, host: new URL(origin).host } }, response => {
      savedStatus = response.statusCode;
      response.resume();
      response.once('end', () => outgoing.destroy());
      response.once('error', () => outgoing.destroy());
    });
    forward.once('error', () => outgoing.destroy());
    incoming.pipe(forward);
  });
  relay.listen(0, '127.0.0.1');
  try {
    await once(relay, 'listening');
    await start();
    const form = await fetch(origin + '/booking');
    const cookie = form.headers.get('set-cookie').split(';')[0];
    const [, token] = (await form.text()).match(/name="csrf_token" value="([^"]+)"/);
    const booking = { method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': token, Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ workshop: 'wheel', name: 'Retry fixture', email: 'retry@example.invalid', guests: 1, consent: true }),
    };
    const age = Date.now() - Number(token.split('.')[0]);
    await delay(Math.max(0, 1550 - age));
    await assert.rejects(fetch(`http://127.0.0.1:${relay.address().port}/api/bookings`, booking));
    assert.equal(savedStatus, 201);
    await stop('SIGKILL');

    const ids = storedIds();
    assert.equal(ids.length, 1);
    await start();
    const retry = await contractResponse(await fetch(origin + '/api/bookings', booking), 'POST', '/api/bookings', 201);
    assert.equal(retry.id, ids[0]);
    assert.deepEqual(storedIds(), ids);
  } finally {
    await stop('SIGTERM');
    const closed = once(relay, 'close');
    relay.close();
    relay.closeAllConnections();
    await closed;
  }
});

test('production HTTPS exposes public pages and closes admin routes without private transport', { timeout: 150000 }, async t => {
  const openssl = locateOpenSsl();
  if (!openssl) return t.skip('OpenSSL is needed to generate a disposable test certificate');
  const directory = await mkdtemp(join(tmpdir(), 'tihaya-forma-tls-'));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  const cert = join(directory, 'cert.pem');
  const secrets = join(directory, 'secrets');
  privateDir(secrets);
  const key = join(secrets, 'tls.key');
  const generated = spawnSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert],
  { windowsHide: true, encoding: 'utf8', timeout: 15000 });
  assert.equal(generated.status, 0, 'Failed to create a disposable certificate');
  const clientKey = join(secrets, 'client.key');
  const clientCert = join(directory, 'client.pem');
  const clientRequest = join(directory, 'client.csr');
  const extensions = join(directory, 'client.cnf');
  await writeFile(extensions, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n');
  const opensslOptions = { windowsHide: true, encoding: 'utf8', timeout: 15000 };
  assert.equal(spawnSync(openssl, ['req', '-new', '-newkey', 'rsa:2048', '-nodes',
    '-subj', '/CN=Fixture administrator', '-keyout', clientKey, '-out', clientRequest], opensslOptions).status, 0);
  assert.equal(spawnSync(openssl, ['x509', '-req', '-days', '1', '-set_serial', '2',
    '-in', clientRequest, '-CA', cert, '-CAkey', key, '-extfile', extensions, '-out', clientCert], opensslOptions).status, 0);
  const client = { cert: await readFile(clientCert), key: await readFile(clientKey) };
  const fingerprint = new X509Certificate(client.cert).fingerprint256.replaceAll(':', '');
  const origin = `https://127.0.0.1:${await availablePort()}`;
  const adminPort = await availablePort();
  const adminOrigin = `https://127.0.0.1:${adminPort}`;
  const recipient = generateRecipient();
  const publicFile = join(directory, 'contacts-public.pem');
  await writeFile(publicFile, recipient.publicKey);
  const env = { ...process.env, APP_MODE: 'production', APP_ORIGIN: origin, APP_BIND: '127.0.0.1',
    ADMIN_TLS_CA_FILE: cert, ADMIN_TLS_CERT_SHA256: fingerprint, TRUST_PROXY: '1', TRUSTED_PROXY_IP: '192.0.2.1',
    ADMIN_PORT: String(adminPort), ADMIN_ORIGIN: adminOrigin,
    CONTACTS_PUBLIC_KEY_FILE: publicFile, CONTACTS_PUBLIC_KEY_SHA256: recipient.id,
    APP_DATA_DIR: join(directory, 'storage'), ADMIN_IP: '127.0.0.1', TLS_CERT_FILE: cert, TLS_KEY_FILE: key,
    OTP_ENCRYPTION_KEY: 'aa'.repeat(32), OTP_ENCRYPTION_KEY_FILE: '' };
  const config = loadConfig(env);
  assert.throws(() => loadTls({ ...config, origin: new URL('https://studio.example.com') }), /APP_ORIGIN/);
  assert.throws(() => loadTls(config, Date.now() + 2 * 86400000), /срок действия/);
  const ca = await readFile(cert);
  const { db: fixtureDb, vault } = await openDatabase(config.dataDir, getOtpKey(config), { recipient: loadRecipient(config) });
  const username = 'fixture-admin';
  let admin;
  try {
    admin = await provisionAdmin(fixtureDb, getOtpKey(config), username, false, vault.trafficKey);
    env.ADMIN_ENROLLMENT_PIN = existingApproval(fixtureDb, getOtpKey(config), username, fingerprint);
  } finally {
    fixtureDb.close();
  }
  let cwd = process.cwd();
  const credentials = {};
  if (process.getuid?.() === 0) {
    cwd = join(directory, 'release');
    for (const item of ['src', 'public', 'node_modules', 'package.json']) {
      await cp(item, join(cwd, item), { recursive: true });
    }
    // Docker can place the checkout below /root. The disposable release can be traversed by nobody.
    await chmod(directory, 0o755);
    await chmod(cwd, 0o755);
    await chmod(cert, 0o644);
    await chmod(publicFile, 0o644);
    for (const entry of await readdir(cwd, { recursive: true, withFileTypes: true })) {
      if (entry.isDirectory()) await chmod(join(entry.parentPath, entry.name), 0o755);
    }
    await chown(env.APP_DATA_DIR, 65534, 65534);
    for (const file of await readdir(env.APP_DATA_DIR)) await chown(join(env.APP_DATA_DIR, file), 65534, 65534);
    await chmod(secrets, 0o700);
    await chown(secrets, 65534, 65534);
    await chown(key, 65534, 65534);
    credentials.uid = 65534;
    credentials.gid = 65534;
  }
  const server = spawn(process.execPath, ['src/server.js'], { env, cwd, windowsHide: true, ...credentials });
  let diagnostics = '';
  server.stderr.on('data', chunk => { diagnostics += chunk; });
  try {
    await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw Error(diagnostics); })]);
    const request = (path, { body, headers, endpoint = origin, ...options } = {}) => new Promise((resolve, reject) => {
      const payload = body === undefined ? undefined : JSON.stringify(body);
      const req = https.request(endpoint + path, { ca, agent: false, ...options, headers: {
        ...(payload === undefined ? {} : { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }),
        ...headers,
      } }, response => {
        const protocol = response.socket.getProtocol();
        const cipher = response.socket.getCipher().name;
        const chunks = [];
        response.on('data', chunk => chunks.push(chunk));
        response.once('error', reject);
        response.once('end', () => resolve({ status: response.statusCode, headers: response.headers, protocol, cipher,
          body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.once('error', reject);
      req.end(payload);
    });
    const page = await request('/', { minVersion: 'TLSv1.3' });
    assert.equal(page.status, 200);
    assert.equal(page.protocol, 'TLSv1.3');
    assert.match(page.headers['strict-transport-security'], /max-age=31536000/);
    const health = await request('/healthz');
    assert.equal(health.status, 200);
    assert.deepEqual(JSON.parse(health.body), { status: 'ok' });
    const tls12 = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' };
    const compatible = await request('/', { ...tls12, ciphers: 'ECDHE-RSA-AES128-GCM-SHA256' });
    assert.equal(compatible.status, 200);
    assert.equal(compatible.protocol, 'TLSv1.2');
    assert.equal(compatible.cipher, 'ECDHE-RSA-AES128-GCM-SHA256');
    await assert.rejects(request('/', { ...tls12, ciphers: 'ECDHE-RSA-AES128-SHA256' }), /handshake failure/i);
    const booking = await request('/booking');
    assert.match(booking.headers['set-cookie'][0], /^__Host-forma_booking_form=[^;]+; HttpOnly; SameSite=Strict; Path=\/; Max-Age=3600; Secure$/);
    assert.equal((await request('/admin')).status, 404);
    assert.equal((await request('/api/admin/bookings', { headers: { 'X-Forwarded-For': env.ADMIN_IP } })).status, 404);
    assert.match(cookie(loadConfig(env), 'fixture'), /^__Host-forma_session=fixture; HttpOnly; SameSite=Strict; Path=\/; Max-Age=1800; Secure$/);

    const formHeaders = (response, source = origin) => ({
      Cookie: response.headers['set-cookie'][0].split(';')[0],
      'X-CSRF-Token': response.body.match(/name="csrf_token" value="([^"]+)"/)[1],
      Origin: source,
    });
    assert.equal((await request('/admin', client)).status, 404);
    await assert.rejects(request('/admin', { endpoint: adminOrigin }), /certificate|socket hang up/i);
    Object.assign(client, { endpoint: adminOrigin });
    const loginPage = await request('/admin', client);
    assert.equal(loginPage.status, 200);
    assert.equal((await request('/admin/client.js', client)).status, 200);
    assert.equal((await request('/assets/style.css', client)).status, 200);
    assert.equal((await request(stylesheet.path, client)).status, 200);
    assert.equal((await request('/booking', client)).status, 404);
    assert.equal((await request('/admin/client.js')).status, 404);
    assert.equal((await request('/api/admin/bookings', client)).status, 401);
    const otp = new TOTP({ secret: Secret.fromBase32(admin.otpSecret) });
    const nextCode = actionCodes(otp);
    const loggedIn = await request('/api/admin/login', { ...client, headers: formHeaders(loginPage, adminOrigin),
      method: 'POST', body: { username, password: admin.password, code: await nextCode() } });
    assert.equal(loggedIn.status, 204);
    const sessionCookie = loggedIn.headers['set-cookie'][0].split(';')[0];
    const session = await request('/api/admin/session', { ...client, headers: { Cookie: sessionCookie } });
    assert.equal(session.status, 200);
    const sessionHeaders = { Cookie: sessionCookie, Origin: adminOrigin, 'X-CSRF-Token': JSON.parse(session.body).csrf };

    const bookingHeaders = formHeaders(booking);
    const formAge = Date.now() - Number(bookingHeaders['X-CSRF-Token'].split('.')[0]);
    await delay(Math.max(0, 1550 - formAge));
    const submission = { method: 'POST', headers: bookingHeaders,
      body: { workshop: 'wheel', name: 'Test visitor', email: 'mtls@example.invalid', guests: 1, consent: true } };
    const [created, repeated] = await Promise.all([request('/api/bookings', submission), request('/api/bookings', submission)]);
    assert.equal(created.status, 201);
    assert.equal(repeated.status, 201);
    const id = JSON.parse(created.body).id;
    assert.equal(JSON.parse(repeated.body).id, id);

    const list = await request('/api/admin/bookings', { ...client, headers: sessionHeaders });
    assert.equal(list.status, 200);
    const { bookings: [item], total } = JSON.parse(list.body);
    assert.equal(total, 1);
    assert.equal(item.id, id);
    const path = `/api/admin/bookings/${id}`;
    const details = await request(path + '/contact', { ...client, headers: sessionHeaders, method: 'POST',
      body: { version: item.version, code: await nextCode() } });
    assert.equal(details.status, 200);
    const contact = JSON.parse(details.body);
    assert.deepEqual(Object.keys(contact), ['envelope']);
    assert.deepEqual(await decryptContact(contact.envelope, id, recipient.privateKey, recipient.passphrase),
      { name: submission.body.name, email: submission.body.email, comment: '' });
    const update = { method: 'PATCH', body: { status: 'confirmed', version: item.version, code: await nextCode() } };
    assert.equal((await request(path, { ...client, ...update, headers: { Origin: adminOrigin, Cookie: sessionCookie } })).status, 403);
    const updated = await request(path, { ...client, ...update, headers: sessionHeaders });
    assert.equal(updated.status, 200);
    assert.deepEqual(JSON.parse(updated.body), { id, status: 'confirmed', version: item.version + 1 });
    assert.equal((await request('/api/admin/logout', { ...client, headers: sessionHeaders, method: 'POST' })).status, 204);
    assert.equal((await request(path + '/contact', { ...client, headers: sessionHeaders, method: 'POST',
      body: { version: item.version + 1 } })).status, 401);
  } finally {
    if (server.exitCode === null && server.signalCode === null) {
      server.kill();
      await once(server, 'exit');
    }
  }
});
