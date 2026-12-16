import { readdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

export const day = 86400000;
export const snapshotName = (time, uuid) => 'snapshot-' + time + '-' + uuid + '.sqlite.age';
const pattern = /^snapshot-([0-9]{13})-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.sqlite\.age$/;
export function timestamp(name) {
  return Number(pattern.exec(name)?.[1]);
}
export function snapshots(folder) {
  return readdirSync(folder, { withFileTypes: true })
    .filter(entry => entry.isFile() && Number.isFinite(timestamp(entry.name)))
    .map(entry => entry.name).sort();
}
export function fresh(name, now = Date.now()) {
  const age = now - timestamp(name);
  return age >= -300000 && age < day;
}
export function prune(folder, now = Date.now()) {
  const files = snapshots(folder);
  if (!files.some(name => fresh(name, now))) return;
  for (const name of files) {
    if (now - timestamp(name) >= 30 * day) unlinkSync(join(folder, name));
  }
}
