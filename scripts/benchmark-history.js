import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { appendHistory, rebuildHistory, verifyHistory } from '../src/history.js';

const db = new DatabaseSync(':memory:', { defensive: true, allowExtension: false });
try {
  db.exec(`
    PRAGMA trusted_schema = OFF;
    CREATE TABLE protected_state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE booking_history (
      id INTEGER PRIMARY KEY, booking_id TEXT NOT NULL, username TEXT NOT NULL,
      from_status TEXT NOT NULL, to_status TEXT NOT NULL, changed_at INTEGER NOT NULL, history_tag TEXT NOT NULL
    );
  `);
  const key = randomBytes(32);
  rebuildHistory(db, key);
  const entry = { bookingId: '0000000000000001', username: 'test-fixture', from: 'new', to: 'confirmed', at: 1 };
  let rows = 0;
  for (const target of [1000, 10000, 30000]) {
    db.exec('BEGIN');
    for (; rows < target; rows++) appendHistory(db, key, entry);
    db.exec('COMMIT');

    const times = [];
    for (let pass = 0; pass < 5; pass++) {
      const start = performance.now();
      verifyHistory(db, key);
      times.push(performance.now() - start);
    }
    times.sort((left, right) => left - right);
    console.log(`${rows} записей, медиана пяти проверок ${times[2].toFixed(1)} мс`);
  }
} finally {
  db.close();
}
