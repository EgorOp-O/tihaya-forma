#!/usr/bin/env bash
set -euo pipefail

fixtures="$1"
host=studio.example.net
edge="https://$host:9443"
site="$(pwd)/deploy"

# Reuse the deployment proxy template and exactly the same public admin-deny include.
sed -e '/^[[:space:]]*listen \[::\]/d' \
  -e 's/listen 80;/listen 127.0.0.1:9080;/' \
  -e 's/listen 443 ssl;/listen 127.0.0.1:9443 ssl;/' \
  -e 's|https://studio.example.net\$request_uri|https://studio.example.net:9443$request_uri|' \
  -e "s|/etc/nginx/tls/site-chain.pem|$fixtures/renewed.pem|" \
  -e "s|/etc/nginx/tls/site.key|$fixtures/privkey.pem|" \
  -e "s|/etc/nginx/tls/backend-ca.pem|$fixtures/renewed.pem|" \
  -e "s|/etc/nginx/tls/admin-ca.pem|$fixtures/admin-ca.pem|" \
  -e "s|/etc/nginx/tls/upstream-proxy.pem|$fixtures/proxy.pem|" \
  -e "s|/etc/nginx/tls/upstream-proxy.key|$fixtures/proxy.key|" \
  -e 's/proxy_set_header Host studio.example.net;/proxy_set_header Host 127.0.0.1:8443;\n        proxy_set_header Origin $ci_origin;/' \
  -e "/^[[:space:]]*location \/ {/i\    include \"$site/nginx-public-admin-deny.conf\";" \
  "$site/nginx.example.conf" > "$fixtures/public-site.conf"

cat > "$fixtures/nginx.conf" <<EOF
pid "$fixtures/nginx.pid";
error_log stderr warn;
events {}
http {
    access_log off;
    client_body_temp_path "$fixtures/client-body";
    proxy_temp_path "$fixtures/proxy-temp";
    fastcgi_temp_path "$fixtures/fastcgi-temp";
    uwsgi_temp_path "$fixtures/uwsgi-temp";
    scgi_temp_path "$fixtures/scgi-temp";
    map \$http_origin \$ci_origin {
        default "https://invalid.invalid";
        "" "";
        "$edge" "https://127.0.0.1:8443";
    }
    include "$fixtures/public-site.conf";
}
EOF
nginx -p "$fixtures/" -c "$fixtures/nginx.conf" -t
nginx -p "$fixtures/" -c "$fixtures/nginx.conf" -g 'daemon off;' &
nginx_pid=$!
trap 'kill "$nginx_pid" 2>/dev/null || true; wait "$nginx_pid" || true' EXIT

curl_args=(--silent --show-error --noproxy '*' --max-time 5
  --resolve "$host:9443:127.0.0.1" --cacert "$fixtures/renewed.pem")
curl "${curl_args[@]}" --fail --retry 5 --retry-connrefused --retry-delay 1 "$edge/healthz" >/dev/null

check_headers() {
  local expected="$1" path="$2" status
  shift 2
  status="$(curl "${curl_args[@]}" "$@" --dump-header "$fixtures/edge.headers" \
    --output "$fixtures/edge.body" --write-out '%{http_code}' "$edge$path")"
  if [[ "$status" != "$expected" ]]; then
    printf '%s returned %s instead of %s\n' "$path" "$status" "$expected" >&2
    return 1
  fi
  grep -Ei '^content-security-policy: .*frame-ancestors .none.' "$fixtures/edge.headers" >/dev/null
  grep -Ei '^strict-transport-security: max-age=31536000; *includeSubDomains' "$fixtures/edge.headers" >/dev/null
}

for path in / /workshops /booking /api/workshops /healthz; do
  check_headers 200 "$path"
  case "$path" in
    /booking) grep -q 'name="csrf_token"' "$fixtures/edge.body" ;;
    /api/workshops) jq -e '.workshops | length > 0' "$fixtures/edge.body" >/dev/null ;;
    /healthz) jq -e '.status == "ok"' "$fixtures/edge.body" >/dev/null ;;
  esac
done

check_headers 200 /booking --cookie-jar "$fixtures/edge.cookies"
token="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$fixtures/edge.body")"
test -n "$token"
sleep 2
check_headers 201 /api/bookings --cookie "$fixtures/edge.cookies" \
  --header "Origin: $edge" --header "X-CSRF-Token: $token" \
  --json '{"workshop":"wheel","name":"CI visitor","email":"nginx@example.invalid","guests":1,"consent":true}'
jq -e '.status == "new" and (.id | test("^[a-f0-9]{16}$"))' "$fixtures/edge.body" >/dev/null

for path in /admin /admin/ /api/admin /api/admin/session /api/admin/bookings; do
  # A browser with the correct test certificate and network still hits the public 404.
  check_headers 404 "$path" --interface 192.0.2.2 --cert "$fixtures/allowed.pem" --key "$fixtures/allowed.key"
  grep -Ei '^cache-control: no-store' "$fixtures/edge.headers" >/dev/null
  if grep -Ei '^(set-cookie|location):' "$fixtures/edge.headers"; then
    printf 'Public denial unexpectedly set a cookie or redirected.\n' >&2
    exit 1
  fi
done

redirect="$(curl --silent --show-error --noproxy '*' --max-time 5 --resolve "$host:9080:127.0.0.1" \
  --output /dev/null --write-out '%{http_code} %{redirect_url}' "http://$host:9080/booking?workshop=wheel")"
test "$redirect" = "308 $edge/booking?workshop=wheel"
printf 'Verified public nginx HTTPS, redirects, catalogue, booking and admin denials.\n'
