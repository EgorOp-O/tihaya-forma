#!/usr/bin/env bash
set -euo pipefail

# The installation paths below belong to a disposable Linux CI runner.
for path in /opt/tihaya-forma /etc/tihaya-forma /var/lib/tihaya-forma /etc/systemd/system/tihaya-forma.service; do
  if [[ -e "$path" ]]; then
    printf 'Test installation path already exists: %s\n' "$path" >&2
    exit 1
  fi
done

fixtures="$(mktemp -d)"
trap 'sudo systemctl stop tihaya-forma.service || true' EXIT
node_bin="$(realpath "$(command -v node)")"
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin tihaya-forma
sudo install -d -m 0755 /opt/tihaya-forma
sudo cp -R src public package.json node_modules /opt/tihaya-forma/
sudo install -d -m 0750 -o root -g tihaya-forma /etc/tihaya-forma /etc/tihaya-forma/tls
sudo install -d -m 0700 /etc/tihaya-forma/credentials

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -set_serial 1 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1,DNS:studio.example.net' \
  -keyout "$fixtures/privkey.pem" -out "$fixtures/original.pem" 2>/dev/null
sudo install -m 0644 "$fixtures/original.pem" /etc/tihaya-forma/tls/fullchain.pem
sudo systemd-creds encrypt --with-key=host --name=tls.key "$fixtures/privkey.pem" /etc/tihaya-forma/credentials/tls.key.cred
openssl rand -hex 32 | sudo systemd-creds encrypt --with-key=host --name=storage.key - /etc/tihaya-forma/credentials/storage.key.cred

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=CI admin CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$fixtures/admin-ca.key" -out "$fixtures/admin-ca.pem" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$fixtures/client.cnf"
for client in allowed other; do
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=CI $client" \
    -keyout "$fixtures/$client.key" -out "$fixtures/$client.csr" 2>/dev/null
  openssl x509 -req -days 1 -in "$fixtures/$client.csr" -CA "$fixtures/admin-ca.pem" \
    -CAkey "$fixtures/admin-ca.key" -CAcreateserial -extfile "$fixtures/client.cnf" \
    -out "$fixtures/$client.pem" 2>/dev/null
done
sudo install -m 0644 "$fixtures/admin-ca.pem" /etc/tihaya-forma/tls/admin-ca.pem
node --input-type=module -e '
  import { generateHybridIdentity, identityToRecipient } from "age-encryption";
  process.stdout.write(await identityToRecipient(await generateHybridIdentity()));
' > "$fixtures/contacts-public.age.pub"
sudo install -m 0644 "$fixtures/contacts-public.age.pub" /etc/tihaya-forma/contacts-public.age.pub
recipient="$(sha256sum "$fixtures/contacts-public.age.pub" | cut -d' ' -f1)"
fingerprint="$(openssl x509 -in "$fixtures/allowed.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"
sudo ip address add 192.0.2.2/32 dev lo
sed -e 's|^APP_ORIGIN=.*|APP_ORIGIN=https://127.0.0.1:8443|' \
  -e 's|^ADMIN_PORT=.*|ADMIN_PORT=9444|' -e 's|^ADMIN_ORIGIN=.*|ADMIN_ORIGIN=https://127.0.0.1:9444|' \
  -e 's|^APP_BIND=.*|APP_BIND=127.0.0.1|' -e 's|^ADMIN_IP=.*|ADMIN_IP=192.0.2.2|' \
  -e "s|^ADMIN_TLS_CERT_SHA256=.*|ADMIN_TLS_CERT_SHA256=$fingerprint|" \
  -e "s|^CONTACTS_PUBLIC_KEY_SHA256=.*|CONTACTS_PUBLIC_KEY_SHA256=$recipient|" \
  deploy/production.env.example > "$fixtures/production.env"
sudo install -m 0640 -o root -g tihaya-forma "$fixtures/production.env" /etc/tihaya-forma/production.env

sudo install -m 0644 deploy/tihaya-forma.service /etc/systemd/system/tihaya-forma.service
sudo install -d -m 0755 /etc/systemd/system/tihaya-forma.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/env APP_MODE=production REQUIRE_PROTECTED_CREDENTIALS=1 %s /opt/tihaya-forma/src/server.js\n' "$node_bin" \
  | sudo tee /etc/systemd/system/tihaya-forma.service.d/runtime.conf >/dev/null
sudo systemd-analyze verify /etc/systemd/system/tihaya-forma.service
sudo systemctl daemon-reload
sudo systemctl start tihaya-forma.service

origin=https://127.0.0.1:8443
curl --silent --show-error --fail --retry 8 --retry-connrefused --retry-delay 1 --max-time 5 \
  --cacert "$fixtures/original.pem" "$origin/api/workshops" >/dev/null
admin_response() {
  curl --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' \
    --cacert "$fixtures/original.pem" "$@"
}
admin_origin=https://127.0.0.1:9444
test "$(admin_response "$origin/admin")" = 404
if admin_response "$admin_origin/admin" >/dev/null 2>&1; then
  printf '%s\n' 'Private admin accepted a TLS connection without a certificate.' >&2
  exit 1
fi
if admin_response --cert "$fixtures/original.pem" --key "$fixtures/privkey.pem" "$admin_origin/admin" >/dev/null 2>&1; then
  printf '%s\n' 'Private admin accepted a certificate from an untrusted CA.' >&2
  exit 1
fi
test "$(admin_response --cert "$fixtures/other.pem" --key "$fixtures/other.key" "$admin_origin/admin")" = 404
test "$(admin_response --cert "$fixtures/allowed.pem" --key "$fixtures/allowed.key" "$admin_origin/admin")" = 200

pid="$(systemctl show -p MainPID --value tihaya-forma.service)"
test "$(systemctl show -p MemorySwapMax --value tihaya-forma.service)" = 0
test "$(systemctl show -p LimitNOFILE --value tihaya-forma.service)" = 4096
systemctl show -p SystemCallFilter --value tihaya-forma.service | grep -qw connect
sudo awk '/^Seccomp:/ {filter = $2} END {exit !(filter == 2)}' "/proc/$pid/status"
sudo awk '/^Uid:/ { user = $2 } /^NoNewPrivs:/ { locked = $2 } END { exit !(user > 0 && locked == 1) }' "/proc/$pid/status"
test "$(sudo stat -c '%U %a' /var/lib/tihaya-forma)" = 'tihaya-forma 700'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /opt/tihaya-forma | grep -Eq '(^|,)ro(,|$)'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /etc/tihaya-forma | grep -Eq '(^|,)ro(,|$)'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /var/lib/tihaya-forma | grep -Eq '(^|,)rw(,|$)'

sudo install -d -m 0700 -o tihaya-forma -g tihaya-forma /var/lib/tihaya-forma-ci-backup
sed "s|/usr/local/bin/node|$node_bin|" deploy/manage-service.sh | sudo tee /opt/tihaya-forma/manage-service.sh >/dev/null
archive=/var/lib/tihaya-forma-ci-backup/snapshot.age
sudo bash /opt/tihaya-forma/manage-service.sh backup:archive "$archive" /etc/tihaya-forma/contacts-public.age.pub "$recipient"
test "$(sudo head -n 1 "$archive")" = age-encryption.org/v1
test "$(sudo find /var/lib/tihaya-forma-ci-backup -mindepth 1 -printf '%f\n')" = snapshot.age

# A normal temp mount must be rejected even if the other service settings match.
sed 's/,noswap,/,/' /opt/tihaya-forma/manage-service.sh > "$fixtures/without-noswap.sh"
if sudo bash "$fixtures/without-noswap.sh" backup:archive "$archive.refused.age" /etc/tihaya-forma/contacts-public.age.pub "$recipient" >"$fixtures/refusal.log" 2>&1; then
  exit 1
fi
grep -q 'tmpfs' "$fixtures/refusal.log"
sudo test ! -e "$archive.refused.age"

wait_for_event() {
  for _ in {1..20}; do
    if sudo journalctl -u tihaya-forma.service -o cat --no-pager | grep -F "\"event\":\"$1\"" >/dev/null; then
      return
    fi
    sleep 0.25
  done
  return 1
}

wait_for_event admin_approval_required

openssl req -x509 -new -days 1 -set_serial 2 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1,DNS:studio.example.net' \
  -key "$fixtures/privkey.pem" -out "$fixtures/renewed.pem" 2>/dev/null
sudo install -m 0644 "$fixtures/renewed.pem" /etc/tihaya-forma/tls/fullchain.pem
sudo systemctl reload tihaya-forma.service
wait_for_event tls_certificate_reloaded
curl --silent --show-error --fail --max-time 5 --cacert "$fixtures/renewed.pem" "$origin/" >/dev/null
serial="$(openssl s_client -connect 127.0.0.1:8443 -CAfile "$fixtures/renewed.pem" </dev/null 2>/dev/null | openssl x509 -noout -serial)"
test "$serial" = 'serial=02'

printf 'Invalid test certificate\n' > "$fixtures/invalid.pem"
sudo install -m 0644 "$fixtures/invalid.pem" /etc/tihaya-forma/tls/fullchain.pem
sudo systemctl reload tihaya-forma.service
wait_for_event tls_certificate_reload_failed
curl --silent --show-error --fail --max-time 5 --cacert "$fixtures/renewed.pem" "$origin/" >/dev/null
test "$(systemctl show -p MainPID --value tihaya-forma.service)" = "$pid"

sudo install -m 0644 "$fixtures/renewed.pem" /etc/tihaya-forma/tls/fullchain.pem
sudo systemctl stop tihaya-forma.service
sudo bash /opt/tihaya-forma/manage-service.sh key:rotate
test ! -f /etc/tihaya-forma/credentials/storage.next.cred
printf 'TRUST_PROXY=1\nTRUSTED_PROXY_IP=127.0.0.1\n' \
  | sudo tee -a /etc/tihaya-forma/production.env >/dev/null
sudo systemctl start tihaya-forma.service
bash test/public-nginx.sh "$fixtures"
printf 'Verified isolation, IP and mTLS, certificate reload, storage rotation and trusted proxy transport.\n'
