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
sudo install -d -m 0700 -o tihaya-forma -g tihaya-forma /etc/tihaya-forma/secrets

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -set_serial 1 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$fixtures/privkey.pem" -out "$fixtures/original.pem" 2>/dev/null
sudo install -m 0600 -o tihaya-forma -g tihaya-forma "$fixtures/privkey.pem" /etc/tihaya-forma/tls/privkey.pem
sudo install -m 0644 "$fixtures/original.pem" /etc/tihaya-forma/tls/fullchain.pem

sed -e 's|^APP_ORIGIN=.*|APP_ORIGIN=https://127.0.0.1:8443|' \
  -e 's|^APP_BIND=.*|APP_BIND=127.0.0.1|' deploy/production.env.example > "$fixtures/production.env"
sudo install -m 0640 -o root -g tihaya-forma "$fixtures/production.env" /etc/tihaya-forma/production.env
sudo -u tihaya-forma "$node_bin" --env-file=/etc/tihaya-forma/production.env /opt/tihaya-forma/src/manage.js key:create

sudo install -m 0644 deploy/tihaya-forma.service /etc/systemd/system/tihaya-forma.service
sudo install -d -m 0755 /etc/systemd/system/tihaya-forma.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/env APP_MODE=production %s /opt/tihaya-forma/src/server.js\n' "$node_bin" \
  | sudo tee /etc/systemd/system/tihaya-forma.service.d/runtime.conf >/dev/null
sudo systemd-analyze verify /etc/systemd/system/tihaya-forma.service
sudo systemctl daemon-reload
sudo systemctl start tihaya-forma.service

origin=https://127.0.0.1:8443
curl --silent --show-error --fail --retry 8 --retry-connrefused --retry-delay 1 --max-time 5 \
  --cacert "$fixtures/original.pem" "$origin/api/workshops" >/dev/null
blocked="$(curl --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' \
  --cacert "$fixtures/original.pem" "$origin/admin")"
test "$blocked" = 404

pid="$(systemctl show -p MainPID --value tihaya-forma.service)"
sudo awk '/^Uid:/ { user = $2 } /^NoNewPrivs:/ { locked = $2 } END { exit !(user > 0 && locked == 1) }' "/proc/$pid/status"
test "$(sudo stat -c '%U %a' /var/lib/tihaya-forma)" = 'tihaya-forma 700'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /opt/tihaya-forma | grep -Eq '(^|,)ro(,|$)'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /etc/tihaya-forma | grep -Eq '(^|,)ro(,|$)'
sudo findmnt -N "$pid" -n -o VFS-OPTIONS --target /var/lib/tihaya-forma | grep -Eq '(^|,)rw(,|$)'

wait_for_event() {
  for _ in {1..20}; do
    if sudo journalctl -u tihaya-forma.service -o cat --no-pager | grep -F "\"event\":\"$1\"" >/dev/null; then
      return
    fi
    sleep 0.25
  done
  return 1
}

openssl req -x509 -new -days 1 -set_serial 2 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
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
printf 'Verified non-root service, private writable state, read-only code and credentials, IP gate, and certificate reload.\n'
