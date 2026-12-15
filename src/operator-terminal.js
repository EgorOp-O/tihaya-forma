import { closeSync, constants, openSync, writeFileSync } from 'node:fs';

export async function withOperatorTerminal(operation) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error('Откройте доверенный интерактивный терминал.');
  }
  if (process.platform === 'win32') {
    return operation(text => new Promise((resolve, reject) => {
      process.stdout.write(text, error => error ? reject(error) : resolve());
    }));
  }
  const terminal = openSync('/dev/tty', constants.O_WRONLY);
  try {
    return await operation(text => writeFileSync(terminal, text));
  } finally {
    closeSync(terminal);
  }
}
