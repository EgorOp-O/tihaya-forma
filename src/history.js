import { createHmac } from 'node:crypto';
import { seal, unseal } from './secrets.js';

const anchorContext = 'forma:history-anchor:v1';
const empty = [0, ''];
// Only keep keyed digests, never journal contents. The chain on disk stays unchanged.
const verifiedBlocks = new WeakMap();
const blockSize = 256;
const maxBlocks = 512;
const readAnchor = (db, key) => {
  const row = db.prepare("SELECT value FROM protected_state WHERE name = 'history'").get();
  if (!row) throw new Error('Отсутствует контрольная запись журнала.');
  return JSON.parse(unseal(row.value, anchorContext, key));
};

function saveAnchor(db, key, head) {
  db.prepare("INSERT OR REPLACE INTO protected_state VALUES ('history', ?)").run(seal(JSON.stringify(head), anchorContext, key));
}

function historyTag(key, previous, row) {
  return createHmac('sha256', key).update(JSON.stringify([
    'history-v1', previous, row.id, row.booking_id, row.username, row.from_status, row.to_status, row.changed_at,
  ])).digest('hex');
}

function checkHead(left, right) {
  if (left[0] !== right[0] || left[1] !== right[1]) throw new Error('Нарушена целостность журнала статусов.');
}

export function verifyHistory(db, key) {
  const cached = verifiedBlocks.get(db);
  const next = [];
  let head = empty;
  const rows = [];
  function verifyBlock() {
    // Include the incoming chain link, all authenticated fields and every stored tag.
    const digest = next.length < maxBlocks
      ? createHmac('sha256', key).update(JSON.stringify(['history-block-v1', head, rows])).digest('hex')
      : null;
    if (digest && cached?.[next.length] === digest) {
      const last = rows.at(-1);
      head = [last[0], last[6]];
    } else {
      for (const [id, booking_id, username, from_status, to_status, changed_at, stored] of rows) {
        const tag = historyTag(key, head[1], { id, booking_id, username, from_status, to_status, changed_at });
        checkHead([id, tag], [id, stored]);
        head = [id, tag];
      }
    }
    if (digest) next.push(digest);
    rows.length = 0;
  }
  const statement = db.prepare(`SELECT id, booking_id, username, from_status, to_status, changed_at, history_tag
    FROM booking_history ORDER BY id`);
  statement.setReturnArrays(true);
  for (const row of statement.iterate()) {
    rows.push(row);
    if (rows.length === blockSize) verifyBlock();
  }
  if (rows.length) verifyBlock();
  checkHead(head, readAnchor(db, key));
  verifiedBlocks.set(db, next);
}

export function rebuildHistory(db, key) {
  let head = empty;
  const update = db.prepare('UPDATE booking_history SET history_tag = ? WHERE id = ?');
  // Keyset batches keep the read cursor separate from updates to the same table.
  const read = db.prepare('SELECT * FROM booking_history WHERE id > ? ORDER BY id LIMIT 200');
  for (let rows = read.all(head[0]); rows.length; rows = read.all(head[0])) {
    for (const row of rows) {
      const tag = historyTag(key, head[1], row);
      update.run(tag, row.id);
      head = [row.id, tag];
    }
  }
  saveAnchor(db, key, head);
}

export function appendHistory(db, key, { bookingId, username, from, to, at }) {
  const head = readAnchor(db, key);
  const last = db.prepare('SELECT id, history_tag FROM booking_history ORDER BY id DESC LIMIT 1').get();
  checkHead(head, last ? [last.id, last.history_tag] : empty);
  const row = { id: head[0] + 1, booking_id: bookingId, username, from_status: from, to_status: to, changed_at: at };
  const tag = historyTag(key, head[1], row);
  db.prepare('INSERT INTO booking_history (id, booking_id, username, from_status, to_status, changed_at, history_tag) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(row.id, bookingId, username, from, to, at, tag);
  saveAnchor(db, key, [row.id, tag]);
}
