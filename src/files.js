import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from 'node:fs';
import { isAbsolute, relative } from 'node:path';

// Inspect the opened file, not just its name. On systems without O_NOFOLLOW,
// the canonical path and file identity checks still apply.
export function readSingleFile(path, maxBytes, check = () => {}) {
  const reject = () => { throw new Error('Проверьте путь, тип и размер файла.'); };
  if (!isAbsolute(path) || relative(path, realpathSync(path)) !== '') reject();
  const before = lstatSync(path, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || !before.size || before.size > maxBytes) reject();
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const fd = openSync(path, flags);
  try {
    const info = fstatSync(fd, { bigint: true });
    if (!info.isFile() || info.nlink !== 1n || info.dev !== before.dev || info.ino !== before.ino
        || info.size !== before.size || info.ctimeNs !== before.ctimeNs) reject();
    check(info);
    const body = Buffer.alloc(Number(info.size));
    try {
      for (let offset = 0; offset < body.length;) {
        const n = readSync(fd, body, offset, body.length - offset, null);
        if (!n) reject();
        offset += n;
      }
      const after = fstatSync(fd, { bigint: true });
      if (after.size !== info.size || after.ctimeNs !== info.ctimeNs || after.nlink !== 1n) reject();
    } catch (error) {
      body.fill(0);
      throw error;
    }
    return { body, modified: Math.floor(Number(info.mtimeMs) / 1000) * 1000 };
  } finally {
    closeSync(fd);
  }
}
