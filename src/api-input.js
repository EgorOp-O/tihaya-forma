import { TextDecoder } from 'node:util';

const decoder = new TextDecoder('utf-8', { fatal: true });
const limit = 4096;

export class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function checkApiQuery(path, query) {
  const seen = new Set();
  for (const [name, value] of query) {
    if (path !== '/api/admin/bookings' || !['page', 'status'].includes(name)
      || seen.has(name) || !value) {
      throw new RequestError(400, 'Проверьте параметры запроса.');
    }
    seen.add(name);
  }
}

export function decodeObject(bytes, allowedFields) {
  try {
    const text = decoder.decode(bytes);
    const body = JSON.parse(text);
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
    for (const name of names) {
      const value = body[name];
      if (!allowedFields.includes(name) || typeof value === 'object'
        || (typeof value === 'string' && !value.isWellFormed())
        || (typeof value === 'number' && !Number.isFinite(value))) {
        throw new RequestError(422, 'Проверьте поля формы.');
      }
    }
    return body;
  } catch (error) {
    if (error instanceof RequestError) throw error;
    throw new RequestError(400, 'Не удалось прочитать JSON.');
  }
}

export async function readJson(req, res, allowedFields, timeoutMs = 8000) {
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
    return decodeObject(buffer.subarray(0, size), allowedFields);
  } finally {
    buffer.fill(0);
  }
}
