import { armor } from 'age-encryption';
import { decodeProtectedHeader } from 'jose';
import { ageArmorHeader } from './contacts.js';

// Build fresh objects from the documented fields. Never serialize a storage
// object, its extra properties, or its custom JSON representation directly.
function invalid() {
  throw new Error('Недопустимый формат ответа API.');
}

function scalar(accept) {
  return value => accept(value) ? value : invalid();
}

function record(shape) {
  const entries = Object.entries(shape);
  return source => {
    if (!source || typeof source !== 'object' || Array.isArray(source)) invalid();
    const result = {};
    for (const [name, project] of entries) {
      if (!Object.hasOwn(source, name)) invalid();
      result[name] = project(source[name]);
    }
    return result;
  };
}

function list(project, max = Infinity) {
  return values => {
    if (!Array.isArray(values) || values.length > max) invalid();
    return Array.from(values, project);
  };
}

const text = scalar(value => typeof value === 'string');
const integer = (min, max = Number.MAX_SAFE_INTEGER) =>
  scalar(value => Number.isSafeInteger(value) && value >= min && value <= max);
const id = scalar(value => typeof value === 'string' && /^[a-f0-9]{16}$/.test(value));
const status = scalar(value => ['new', 'confirmed', 'declined'].includes(value));
const version = integer(1);
const remainingMs = integer(0, 600000);
const workshop = record({ slug: text, title: text, description: text, duration: integer(1), price: integer(0) });
const item = record({ id, workshop: text, guests: integer(1, 4), status, version, createdAt: integer(0) });
const count = integer(0);
const localContact = record({ name: text, email: text, comment: text });
const offlineContact = record({ envelope: text });
const agePrefix = Buffer.from('age-encryption.org/v1\n');

// Check the wire format only. The offline client authenticates and decrypts it.
function encryptedContact(value, bookingId) {
  const { envelope } = offlineContact(value);
  if (envelope.length > 12288) invalid();
  if (envelope.startsWith(ageArmorHeader)) {
    const bytes = armor.decode(envelope);
    if (!agePrefix.equals(bytes.subarray(0, agePrefix.length))
      || armor.encode(bytes) !== envelope) invalid();
  } else {
    if (!/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){4}$/.test(envelope)) invalid();
    const header = decodeProtectedHeader(envelope);
    if (header.alg !== 'RSA-OAEP-256' || header.enc !== 'A256GCM' || header.typ !== 'forma-contact-v1'
      || header.booking !== id(bookingId) || typeof header.kid !== 'string' || !/^[a-f0-9]{64}$/.test(header.kid)) invalid();
  }
  return { envelope };
}

const responses = new Map([
  ['listWorkshops', record({ workshops: list(workshop) })],
  ['createBooking', record({ id, status: scalar(value => value === 'new') })],
  ['getAdminSession', record({ username: text, remainingMs,
    csrf: scalar(value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value)) })],
  ['listBookings', record({
    bookings: list(item, 20), counts: record({ new: count, confirmed: count, declined: count }),
    contactMode: scalar(value => value === 'offline' || value === 'local'),
    total: count, page: integer(1, 999999), pageSize: integer(20, 20), remainingMs,
  })],
  ['updateBookingStatus', record({ id, status, version })],
]);

export function responseBody(operation, value, offline = true, bookingId) {
  if (operation === 'releaseBookingContact') return offline ? encryptedContact(value, bookingId) : localContact(value);
  const project = responses.get(operation);
  if (!project) invalid();
  const body = project(value);
  if (operation === 'listBookings' && body.contactMode !== (offline ? 'offline' : 'local')) invalid();
  return body;
}
