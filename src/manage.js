import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Readable } from 'node:stream';
import { archiveRecipient, writeArchive, writeBackupArchive } from './archives.js';
import { existingApproval, createStorageKey, getOtpKey, provisionAdmin, rotateStorageKey, usernameFormat } from './auth.js';
import { loadConfig, requireUnprivileged } from './config.js';
import { encryptForRecipient, loadRecipient } from './contacts.js';
import { upgradeLegacyContacts, createBackup, exportBookings, holdStorageLease, insertBooking, openDatabase, purgeBookings, transaction } from './db.js';
import { withOperatorTerminal } from './operator-terminal.js';

const [action, argument, value, fingerprint] = process.argv.slice(2);
let db;
let lease;
try {
  const config = loadConfig();
  requireUnprivileged(config);
  if (action !== 'key:create') lease = holdStorageLease(config.dataDir, ['key:rotate', 'contacts:upgrade'].includes(action));
  if (action === 'key:create') {
    createStorageKey(config);
    console.log('Ключ сохранён в OTP_ENCRYPTION_KEY_FILE. Сделайте отдельную защищённую резервную копию.');
  } else if (action === 'key:rotate') {
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    await rotateStorageKey(config, loadRecipient(config));
    console.log('Ключ базы обновлён. Активные сессии отозваны.');
  } else if (action === 'contacts:upgrade') {
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    const recipient = loadRecipient({ ...config, contactsRequirePq: true });
    const storage = await openDatabase(config.dataDir, getOtpKey(config), { recipient });
    db = storage.db;
    const changed = await upgradeLegacyContacts(db, storage.vault);
    console.log(JSON.stringify({ event: 'contacts_upgraded', changed }));
  } else if (action === 'backup:archive') {
    const recipient = archiveRecipient(argument, value, fingerprint);
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    await writeBackupArchive(config.dataDir, getOtpKey(config), argument, recipient, loadRecipient(config));
    console.log('Зашифрованная резервная копия готова.');
  } else if (action === 'backup:create') {
    if (!argument) throw new Error('Использование: npm run backup:create -- <абсолютный путь к каталогу копий>.');
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    const path = await createBackup(config.dataDir, getOtpKey(config), argument, loadRecipient(config));
    console.log(`Резервная копия готова: ${path}`);
  } else if (action === 'bookings:purge' || action === 'bookings:export') {
    const recipient = action === 'bookings:export' ? archiveRecipient(argument, value, fingerprint) : null;
    if (!existsSync(join(config.dataDir, 'studio.sqlite'))) throw new Error('Исходная база данных не найдена.');
    const storage = await openDatabase(config.dataDir, getOtpKey(config), { recipient: loadRecipient(config) });
    db = storage.db;
    if (action === 'bookings:purge') {
      if (argument !== '--days' || !/^[1-9]\d{0,3}$/.test(value ?? '')) {
        throw new Error('Укажите срок хранения в полных днях, например bookings:purge --days 90.');
      }
      const removed = purgeBookings(db, storage.vault, Date.now() - Number(value) * 86400000);
      console.log(JSON.stringify({ event: 'bookings_purged', removed }));
    } else {
      const payload = Buffer.from(JSON.stringify(exportBookings(db, storage.vault)) + '\n');
      try {
        await writeArchive(argument, recipient, Readable.from([payload]));
      } finally {
        payload.fill(0);
      }
      console.log('Зашифрованный экспорт заявок готов.');
    }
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
  } else if (['admin:create', 'admin:reset', 'admin:approval'].includes(action)) {
    await withOperatorTerminal(async display => {
      let username = argument;
      if (username === undefined) {
        const input = createInterface({ input: process.stdin, output: process.stdout });
        try { username = await input.question('Логин администратора: '); }
        finally { input.close(); }
      }
      if (!usernameFormat.test(username ?? '')) throw new Error('Логин должен содержать от 3 до 32 строчных латинских букв, цифр, _ или -.');
      if (action === 'admin:approval' && (!config.production || !existsSync(join(config.dataDir, 'studio.sqlite')))) {
        throw new Error('Нужна существующая база в режиме production.');
      }
      const key = getOtpKey(config);
      const storage = await openDatabase(config.dataDir, key, { recipient: loadRecipient(config) });
      db = storage.db;
      if (action === 'admin:approval') {
        const pin = existingApproval(db, key, username, config.adminCertFingerprint);
        await display('ADMIN_ENROLLMENT_PIN=' + pin + '\n');
        return;
      }
      const reset = action === 'admin:reset';
      const credentials = await provisionAdmin(db, key, username, reset, storage.vault.trafficKey);
      if (reset) console.error(JSON.stringify({ event: 'admin_reset', at: new Date().toISOString() }));
      await display(`Логин: ${username}\nПароль: ${credentials.password}\nКлюч TOTP (Base32): ${credentials.otpSecret}\n`
        + 'В приложении-аутентификаторе добавьте ключ вручную: 6 цифр, SHA‑1, интервал 30 секунд.\n'
        + 'Одноразовые коды восстановления\n' + credentials.recoveryCodes.join('\n') + '\n');
    });
  } else {
    throw new Error('Использование: npm run admin:create -- supervisor (логин: 3–32 строчных латинских символа, цифры, _ или -).');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  db?.close();
  lease?.close();
}
