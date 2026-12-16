import { unlinkSync, writeFileSync } from 'node:fs';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { readSingleFile } from '../src/files.js';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { assertPrivateLocation } from '../src/config.js';
import { loadRecipient } from '../src/contacts.js';
import { privateDir, privateFile } from '../src/db.js';
import { withOperatorTerminal } from '../src/operator-terminal.js';
import { checkContactKey, decryptContact, generateHybridRecipient } from './contacts.js';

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
  const { body } = readSingleFile(resolve(path), 12288);
  try { return body.toString('utf8'); }
  finally { body.fill(0); }
}

const [action, directory, file, previousDirectory] = process.argv.slice(2);
try {
  if (!process.stdin.isTTY || !process.stdout.isTTY || !directory || !isAbsolute(directory)) {
    throw new Error('Нужны интерактивный терминал и абсолютный путь к каталогу ключей.');
  }
  assertPrivateLocation(directory);
  if (action === 'keys') {
    await withOperatorTerminal(async display => {
      privateDir(directory);
      const credentials = await generateHybridRecipient();
      const privatePath = join(directory, 'contacts-private.age');
      const publicPath = join(directory, 'contacts-public.age.pub');
      writeFileSync(privatePath, credentials.privateKey, { flag: 'wx', mode: 0o600 });
      try {
        privateFile(privatePath);
        writeFileSync(publicPath, credentials.publicKey + '\n', { flag: 'wx', mode: 0o600 });
      } catch (error) {
        unlinkSync(privatePath);
        throw error;
      }
      console.log('На сервер передайте только contacts-public.age.pub и отпечаток.');
      console.log('CONTACTS_PUBLIC_KEY_SHA256=' + credentials.id);
      console.log('Сохраните этот код отдельно от contacts-private.age. Он показывается один раз.');
      await display(credentials.passphrase + '\n');
    });
  } else if (action === 'check') {
    if (!/^[a-f0-9]{64}$/i.test(file ?? '') || (previousDirectory && previousDirectory !== '--legacy')) {
      throw new Error('Укажите SHA-256 открытого ключа. Для прежней пары JWE добавьте --legacy.');
    }
    const legacy = previousDirectory === '--legacy';
    const recipient = loadRecipient({
      contactsPublicFile: join(directory, legacy ? 'contacts-public.pem' : 'contacts-public.age.pub'),
      contactsFingerprint: file.toLowerCase(), contactsRequirePq: !legacy,
    });
    const path = join(directory, legacy ? 'contacts-private.pem' : 'contacts-private.age');
    privateFile(path);
    await checkContactKey(recipient, readBounded(path), await promptPassphrase());
    console.log('Ключи соответствуют отпечатку. Тестовое сообщение расшифровано.');
  } else if (action === 'open' && file) {
    const match = /^contact-([a-f0-9]{16})(?: \(\d+\))?\.(age|jwe)$/.exec(basename(file));
    if (!match) throw new Error('Укажите скачанный файл contact-<номер>.age или contact-<номер>.jwe.');
    const [, id, format] = match;
    const privatePath = join(directory, format === 'age' ? 'contacts-private.age' : 'contacts-private.pem');
    privateFile(privatePath);
    const envelope = readBounded(file).trim();
    const privateKey = readBounded(privatePath);
    const code = await promptPassphrase();
    try {
      const contact = await decryptContact(envelope, id, privateKey, code, async () => {
        if (!previousDirectory || !isAbsolute(previousDirectory)) {
          console.error('Укажите каталог старого ключа JWE дополнительным аргументом после файла.');
          throw new Error();
        }
        assertPrivateLocation(previousDirectory);
        const previousPath = join(previousDirectory, 'contacts-private.pem');
        privateFile(previousPath);
        console.log('Для старой заявки потребуется также код ключа JWE.');
        return { privateKey: readBounded(previousPath), passphrase: await promptPassphrase() };
      });
      const safe = value => value.replace(/[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu, ' ');
      await withOperatorTerminal(display => display(
        'Заявка № ' + id.toUpperCase() + '\n'
        + 'Имя — ' + safe(contact.name) + '\n'
        + 'Почта — ' + safe(contact.email) + '\n'
        + 'Пожелания — ' + safe(contact.comment) + '\n'));
    } catch {
      throw new Error('Не удалось открыть заявку. Проверьте ключ, код, имя и целостность файла.');
    }
  } else {
    throw new Error('Используйте contacts:keys, contacts:check или contacts:open.');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
