import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { day, timestamp, snapshotName, fresh, snapshots, prune } from '../deploy/snapshot-files.js';

test('a verified new snapshot is required before expiration of managed copies', t => {
  const dir = mkdtempSync(join(tmpdir(), 'forma-rotation-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = Date.now();
  const create = age => {
    const name = snapshotName(now - age, randomUUID());
    writeFileSync(join(dir, name), 'fixture');
    return name;
  };
  const old = create(31 * day);
  const keep = create(29 * day);
  const foreign = join(dir, 'manual.age');
  writeFileSync(foreign, 'fixture');
  prune(dir, now);
  assert.deepEqual(snapshots(dir), [old, keep]);
  const latest = create(0);
  assert.equal(timestamp(latest), now);
  assert.ok(fresh(latest, now));
  assert.ok(!fresh(latest, now + day));
  assert.ok(!fresh(latest, now - 600000));
  assert.ok(Number.isNaN(timestamp('../' + latest)));
  prune(dir, now);
  assert.deepEqual(snapshots(dir), [keep, latest]);
  assert.ok(existsSync(foreign));
});
