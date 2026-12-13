import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { createStorageKey, getOtpKey, provisionAdmin, usernameFormat } from './auth.js';
import { loadConfig, requireUnprivileged } from './config.js';
import { encryptForRecipient, loadRecipient } from './contacts.js';
import { createBackup, insertBooking, openDatabase, transaction } from './db.js';

const [action, argument] = process.argv.slice(2);
let db;
try {
  const config = loadConfig();
  requireUnprivileged(config);
  if (action === 'key:create') {
    createStorageKey(config);
    console.log('Ключ сохранён в OTP_ENCRYPTION_KEY_FILE. Сделайте отдельную защищённую резервную копию.');
  } else if (action === 'backup:create') {
    if (!argument) throw new Error('Использование: npm run backup:create -- <абсолютный путь к каталогу копий>.');
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    const path = await createBackup(config.dataDir, getOtpKey(config), argument, loadRecipient(config));
    console.log(`Резервная копия готова: ${path}`);
  } else if (action === 'seed') {
    if (config.production) throw new Error('Демонстрационные заявки доступны в локальном режиме.');
    const recipient = loadRecipient(config);
    const storage = await openDatabase(config.dataDir, getOtpKey(config), { recipient });
    db = storage.db;
    const rows = [
      ['de00000000000001', 'wheel', 'Мария Тестова', 'maria@example.com', 2, 'Хотим прийти вдвоём в выходные.', 'new'],
      ['de00000000000002', 'handbuilding', 'Антон Примеров', 'anton@example.com', 1, '', 'confirmed'],
      ['de00000000000003', 'glazing', 'Ирина Демо', 'irina@example.com', 3, 'Интересует вечернее занятие.', 'declined'],
    ];
    const prepared = await Promise.all(rows.map(async ([id, workshop, name, email, guests, comment, status], i) => {
      const booking = { id, workshop, name, email, guests, comment, status, createdAt: Date.now() - i * 3600000 };
      if (recipient) booking.envelope = await encryptForRecipient(recipient, booking);
      return booking;
    }));
    transaction(db, () => prepared.forEach(booking => insertBooking(db, storage.vault, booking)));
    console.log('Каталог и три демонстрационные заявки готовы.');
  } else if (['admin:create', 'admin:reset'].includes(action)) {
    if (!process.stdout.isTTY && config.production) throw new Error('Откройте доверенный интерактивный терминал.');
    let username = argument;
    if (username === undefined && process.stdin.isTTY) {
      const input = createInterface({ input: process.stdin, output: process.stdout });
      try { username = await input.question('Логин администратора: '); }
      finally { input.close(); }
    }
    if (!usernameFormat.test(username ?? '')) throw new Error('Логин должен содержать от 3 до 32 строчных латинских букв, цифр, _ или -.');
    const key = getOtpKey(config);
    ({ db } = await openDatabase(config.dataDir, key, { recipient: loadRecipient(config) }));
    const credentials = await provisionAdmin(db, key, username, action === 'admin:reset');
    console.log(`Логин: ${username}\nПароль: ${credentials.password}\nКлюч TOTP (Base32): ${credentials.otpSecret}`);
    console.log('В приложении-аутентификаторе добавьте ключ вручную: 6 цифр, SHA‑1, интервал 30 секунд.');
  } else {
    throw new Error('Использование: npm run admin:create -- supervisor (логин: 3–32 строчных латинских символа, цифры, _ или -).');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  db?.close();
}
