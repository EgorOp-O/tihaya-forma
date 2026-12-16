import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { checkApiQuery, decodeObject, readJson, requestBodies } from '../src/api-input.js';
import { createConcurrencyLimiter } from '../src/limits.js';
import { createTrafficMeter } from '../src/monitor.js';
import { checkPublicPages } from '../deploy/public-check.js';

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
    if (url.pathname === '/healthz') return Response.json({ status: 'ok' });
    if (url.pathname === '/api/workshops') return Response.json({ workshops: [{ slug: 'wheel', title: 'Test' }] });
    return new Response('<form id="booking-form"><input name="csrf_token"></form>', { headers: { 'Content-Type': 'text/html' } });
  };
  const result = await checkPublicPages(origin, fetchPage);
  assert.deepEqual(result.map(r => r.ok), [true, true, true]);
  for (const entry of result) assert.deepEqual(Object.keys(entry), ['path', 'ok', 'ms']);
  const invalid = await checkPublicPages(origin, async url => {
    if (url.pathname === '/healthz') throw new Error('offline');
    if (url.pathname === '/booking') return new Response(' '.repeat(65537), { headers: { 'Content-Type': 'text/html' } });
    return Response.json({ workshops: [] });
  });
  assert.deepEqual(invalid.map(r => r.ok), [false, false, false]);
});
