import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';

const script = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$value = [Convert]::FromBase64String([Console]::In.ReadLine())
$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
$entropy = [System.Text.Encoding]::UTF8.GetBytes('tihaya-forma:storage-key:v1')
if ($env:FORMA_DPAPI_ACTION -eq 'protect') {
  $result = [System.Security.Cryptography.ProtectedData]::Protect($value, $entropy, $scope)
} else {
  $result = [System.Security.Cryptography.ProtectedData]::Unprotect($value, $entropy, $scope)
}
[Console]::Write([Convert]::ToBase64String($result))
`;

export function windowsProtect(value, action) {
  const shell = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (/^(?:OTP_|APP_|TLS_|ADMIN_|FORMA_|PSModulePath$)/i.test(name)) delete env[name];
  }
  const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], {
    env: { ...env, PSModulePath: join(dirname(shell), 'Modules'), FORMA_DPAPI_ACTION: action },
    input: value.toString('base64') + '\n',
    encoding: 'utf8',
    windowsHide: true,
    timeout: 10000,
    maxBuffer: 32768,
  });
  if (result.status !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(result.stdout)) {
    throw new Error('Не удалось обработать ключ Windows DPAPI. Проверьте учётную запись Windows.');
  }
  return Buffer.from(result.stdout, 'base64');
}
