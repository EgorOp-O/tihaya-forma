import { TextDecoder } from 'node:util';

const decoder = new TextDecoder('utf-8', { fatal: true });
const limit = 4096;

function fields(required, optional = {}) {
  return Object.freeze({
    types: Object.freeze({ ...required, ...optional }),
    required: Object.freeze(Object.keys(required)),
  });
}

// Keep the runtime independent of the development-only OpenAPI parser.
export const requestBodies = Object.freeze({
  createBooking: fields(
    { workshop: 'string', name: 'string', email: 'string', guests: 'integer', consent: 'boolean' },
    { comment: 'string', website: 'string' },
  ),
  adminLogin: fields({ username: 'string', password: 'string', code: 'string' }),
  changeAdminPassword: fields({ password: 'string', newPassword: 'string', code: 'string' }),
  revokeAdminSessions: fields({ code: 'string' }),
  releaseBookingContact: fields({ version: 'integer', code: 'string' }),
  updateBookingStatus: fields({ status: 'string', version: 'integer', code: 'string' }),
});

export class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function checkApiQuery(path, query, raw = query.toString()) {
  // All supported query parameters are plain ASCII names, slugs or numbers.
  if (raw !== query.toString()) throw new RequestError(400, 'Проверьте параметры запроса.');
  const seen = new Set();
  for (const [name, value] of query) {
    if (path !== '/api/admin/bookings' || !['page', 'status'].includes(name)
      || seen.has(name) || !value) {
      throw new RequestError(400, 'Проверьте параметры запроса.');
    }
    seen.add(name);
  }
}

export function checkRouteInput(path, query, raw, headers) {
  if (path.startsWith('/api/') || path === '/healthz' || path === '/admin' || path.startsWith('/admin/')) {
    checkApiQuery(path, query, raw);
  }
  if (path === '/booking' && query.has('workshop')) {
    const values = query.getAll('workshop');
    if (values.length !== 1 || !/^[a-z-]{1,40}$/.test(values[0])) {
      throw new RequestError(400, 'Проверьте выбранный мастер-класс.');
    }
  }
  if (['x-http-method-override', 'x-method-override', 'x-http-method', 'x-original-url', 'x-rewrite-url']
    .some(field => Object.hasOwn(headers, field))) {
    throw new RequestError(400, 'Используйте метод и адрес из строки запроса.');
  }
}

export function decodeObject(bytes, schema) {
  try {
    const text = decoder.decode(bytes);
    const invalid = () => new RequestError(422, 'Проверьте поля формы.');
    const body = JSON.parse(text, (_key, value, context) => {
      // Check the original spelling too, before accepting a rounded JS Number.
      if (typeof value === 'number' && (!Number.isSafeInteger(value) || !/^[0-9]+$/.test(context.source))) {
        throw invalid();
      }
      return value;
    });
    if (!body || Object.getPrototypeOf(body) !== Object.prototype) throw new Error();
    // The contract only permits flat objects. In valid JSON each colon outside
    // a string is one member, including names which JSON.parse would overwrite.
    let members = 0;
    let quoted = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (quoted && c === '\\') i++;
      else if (c === '"') quoted = !quoted;
      else if (!quoted && c === ':') members++;
    }
    const names = Object.keys(body);
    if (members !== names.length) throw new Error();
    if (schema.required.some(name => !Object.hasOwn(body, name))) throw invalid();
    for (const name of names) {
      const value = body[name];
      const type = typeof value === 'number' ? 'integer' : typeof value;
      if (!Object.hasOwn(schema.types, name) || schema.types[name] !== type
        || (type === 'string' && !value.isWellFormed())) throw invalid();
    }
    return Object.assign(Object.create(null), body);
  } catch (error) {
    if (error instanceof RequestError) throw error;
    throw new RequestError(400, 'Не удалось прочитать JSON.');
  }
}

export async function readJson(req, res, schema, timeoutMs = 8000) {
  const type = req.headers['content-type'] ?? '';
  if (req.headersDistinct['content-type']?.length !== 1 || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(type)
    || req.headersDistinct['content-encoding']) {
    throw new RequestError(415, 'Отправьте JSON в UTF-8.');
  }
  const tooLarge = () => new RequestError(413, 'Слишком большой запрос.');
  if (Number(req.headers['content-length']) > limit) throw tooLarge();
  const buffer = Buffer.alloc(limit);
  let size = 0;
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => fail(new RequestError(408, 'Истекло время приёма данных.')), timeoutMs);
      function cleanup() {
        clearTimeout(timer);
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('close', onClose);
        req.off('error', onClose);
      }
      function fail(error) {
        cleanup();
        req.pause();
        if (!res.headersSent) res.setHeader('Connection', 'close');
        reject(error);
      }
      function onData(chunk) {
        if (size + chunk.length > limit) return fail(tooLarge());
        size += chunk.copy(buffer, size);
      }
      function onEnd() {
        cleanup();
        resolve();
      }
      function onClose() {
        fail(new RequestError(400, 'Получены неполные данные.'));
      }
      req.once('error', onClose);
      req.once('close', onClose);
      req.once('end', onEnd);
      req.on('data', onData);
    });
    return decodeObject(buffer.subarray(0, size), schema);
  } finally {
    buffer.fill(0);
  }
}
