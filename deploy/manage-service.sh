#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
  admin:create|admin:reset) output=--pty ;;
  backup:create) output=--pipe ;;
  *) printf 'Use admin:create, admin:reset, or backup:create.\n' >&2
     exit 2 ;;
esac

exec systemd-run "$output" --wait --collect \
  --property=User=tihaya-forma --property=Group=tihaya-forma \
  --property=WorkingDirectory=/opt/tihaya-forma --property=UMask=0077 \
  --property=NoNewPrivileges=yes --property=LimitCORE=0 \
  --property=EnvironmentFile=/etc/tihaya-forma/production.env \
  --property=LoadCredentialEncrypted=storage.key:/etc/tihaya-forma/credentials/storage.key.cred \
  --property=LoadCredentialEncrypted=tls.key:/etc/tihaya-forma/credentials/tls.key.cred \
  /usr/bin/env APP_MODE=production REQUIRE_PROTECTED_CREDENTIALS=1 \
  /usr/local/bin/node /opt/tihaya-forma/src/manage.js "$@"
