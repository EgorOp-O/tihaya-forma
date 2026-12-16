#!/usr/bin/env bash
set -euo pipefail

credentials=/etc/tihaya-forma/credentials
next_credentials=()
workarea=(--property=PrivateTmp=yes)
archive_env=()
case "${1:-}" in
  admin:create|admin:reset|admin:approval) output=--pty ;;
  contacts:upgrade|bookings:purge|bookings:export) output=--pipe ;;
  backup:archive)
    output=--pipe
    # The kernel releases this private mount even if the worker is killed.
    workarea=(--property=TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,noswap,size=128M,mode=1777
              --property=MemorySwapMax=0 --property=MemoryMax=512M)
    archive_env=(TMPDIR=/tmp SQLITE_TMPDIR=/tmp)
    ;;
  key:rotate)
    output=--pipe
    state="$(systemctl show -p ActiveState --value tihaya-forma.service)"
    if [[ "$state" != inactive && "$state" != failed ]]; then
      printf 'Stop tihaya-forma.service before rotating the key.\n' >&2
      exit 1
    fi
    if [[ ! -f "$credentials/storage.next.cred" ]]; then
      openssl rand -hex 32 | systemd-creds encrypt --with-key="${CREDENTIAL_KEY_MODE:-host}" \
        --name=storage.next - "$credentials/storage.next.cred"
    fi
    next_credentials=(--property="LoadCredentialEncrypted=storage.next:$credentials/storage.next.cred")
    ;;
  *) printf 'Use contacts:upgrade, admin:approval, admin:create, admin:reset, backup:archive, bookings:purge, bookings:export, or key:rotate.\n' >&2
     exit 2 ;;
esac

systemd-run "$output" --wait --collect \
  --property=User=tihaya-forma --property=Group=tihaya-forma \
  --property=WorkingDirectory=/opt/tihaya-forma --property=UMask=0077 \
  --property=NoNewPrivileges=yes --property=LimitCORE=0 \
  --property=PrivateNetwork=yes "${workarea[@]}" \
  --property=EnvironmentFile=/etc/tihaya-forma/production.env \
  --property="LoadCredentialEncrypted=storage.key:$credentials/storage.key.cred" "${next_credentials[@]}" \
  /usr/bin/env APP_MODE=production REQUIRE_PROTECTED_CREDENTIALS=1 "${archive_env[@]}" \
  /usr/local/bin/node /opt/tihaya-forma/src/manage.js "$@"

if [[ "$1" == key:rotate ]]; then
  promoted="$(mktemp "$credentials/.storage.promote.XXXXXXXX")"
  trap 'rm -f -- "$promoted"' EXIT
  systemd-creds decrypt --name=storage.next "$credentials/storage.next.cred" - \
    | systemd-creds encrypt --with-key="${CREDENTIAL_KEY_MODE:-host}" --name=storage.key - "$promoted"
  sync -f "$promoted"
  mv -T -- "$promoted" "$credentials/storage.key.cred"
  sync -f "$credentials"
  rm -f -- "$credentials/storage.next.cred"
elif [[ "$1" == admin:reset ]]; then
  logger --tag tihaya-forma-admin -- '{"event":"admin_reset"}'
fi
