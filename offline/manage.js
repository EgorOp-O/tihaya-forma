import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { assertPrivateLocation } from '../src/config.js';
import { privateDir, privateFile } from '../src/db.js';
import { decryptContact, generateRecipient } from './contacts.js';

async function promptPassphrase() {
  const output = new Writable({ write(_chunk, _encoding, done) { done(); } });
  const reader = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
  const controller = new AbortController();
  reader.once('SIGINT', () => controller.abort());
  try {
    process.stdout.write('Код открытия ключа (ввод скрыт) ');
    return await reader.question('', { signal: controller.signal });
  } finally {
    reader.close();
    process.stdout.write('\n');
  }
}

function readBounded(path) {
  const info = lstatSync(path);
  if (!info.isFile() || info.size > 12288) throw new Error('Некорректный файл.');
  return readFileSync(path, 'utf8');
}

const [action, directory, file] = process.argv.slice(2);
try {
  if (!process.stdin.isTTY || !process.stdout.isTTY || !directory || !isAbsolute(directory)) {
    throw new Error('Нужны интерактивный терминал и абсолютный путь к каталогу ключей.');
  }
  assertPrivateLocation(directory);
  const privatePath = join(directory, 'contacts-private.pem');
  if (action === 'keys') {
    privateDir(directory);
    const credentials = generateRecipient();
    const publicPath = join(directory, 'contacts-public.pem');
    writeFileSync(privatePath, credentials.privateKey, { flag: 'wx', mode: 0o600 });
    privateFile(privatePath);
    writeFileSync(publicPath, credentials.publicKey, { flag: 'wx', mode: 0o600 });
    console.log('На сервер передайте только contacts-public.pem и отпечаток');
    console.log('CONTACTS_PUBLIC_KEY_SHA256=' + credentials.id);
    console.log('Сохраните этот код отдельно от contacts-private.pem. Он показывается один раз.');
    console.log(credentials.passphrase);
  } else if (action === 'open' && file) {
    const id = /^contact-([a-f0-9]{16})(?: \(\d+\))?\.jwe$/.exec(basename(file))?.[1];
    if (!id) throw new Error('Укажите скачанный файл contact-<номер>.jwe.');
    privateFile(privatePath);
    const envelope = readBounded(file).trim();
    const pem = readBounded(privatePath);
    const code = await promptPassphrase();
    try {
      const contact = await decryptContact(envelope, id, pem, code);
      const safe = value => value.replace(/[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu, ' ');
      console.log('Заявка № ' + id.toUpperCase());
      console.log('Имя — ' + safe(contact.name));
      console.log('Почта — ' + safe(contact.email));
      console.log('Пожелания — ' + safe(contact.comment));
    } catch {
      throw new Error('Не удалось открыть заявку. Проверьте ключ, код, имя и целостность файла.');
    }
  } else {
    throw new Error('Используйте contacts:keys или contacts:open с каталогом ключей и файлом заявки.');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
