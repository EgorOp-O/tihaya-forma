#!/usr/bin/env bash
set -euo pipefail

app=http://127.0.0.1:3100
zap=http://127.0.0.1:39180
fixture="$(mktemp -d)"
zap_id=
app_pid=
cleanup() {
  [[ -z "$app_pid" ]] || kill "$app_pid" 2>/dev/null || true
  [[ -z "$zap_id" ]] || docker rm -f "$zap_id" >/dev/null 2>&1 || true
  find "$fixture" -depth -delete
}
trap cleanup EXIT
APP_MODE=local APP_ORIGIN="$app" APP_DATA_DIR="$fixture/data" node src/server.js >"$fixture/app.log" 2>&1 &
app_pid=$!
curl --silent --show-error --fail --retry 10 --retry-connrefused --retry-delay 1 "$app/healthz" >/dev/null

api_key="$(openssl rand -hex 32)"
printf '::add-mask::%s\n' "$api_key"
zap_id="$(docker run --detach --network host \
  ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c \
  zap.sh -daemon -host 127.0.0.1 -port 39180 -config "api.key=$api_key" -config pscans.scanOnlyInScope=false)"
api() { curl --fail --silent --show-error --max-time 10 -H "X-ZAP-API-Key: $api_key" "$zap/JSON/$1"; }
for _ in {1..60}; do
  if api core/view/version/ >"$fixture/zap.json" 2>/dev/null; then break; fi
  sleep 2
done
api core/view/version/
# Visit only declared routes on the disposable app. ZAP analyzes the recorded responses passively.
for path in / /workshops /booking /studio /privacy /admin /api/workshops /healthz /robots.txt \
  /.well-known/security.txt /favicon.ico /assets/app.js /assets/style.css; do
  curl --silent --show-error --fail --max-time 10 --noproxy '' --proxy "$zap" "$app$path" >/dev/null
done
for _ in {1..60}; do
  if [[ "$(api pscan/view/recordsToScan/ | jq -r .recordsToScan)" == 0 ]]; then break; fi
  sleep 1
done
test "$(api pscan/view/recordsToScan/ | jq -r .recordsToScan)" = 0
api "alert/view/alerts/?baseurl=$app&count=500" | jq \
  '[(.alerts // [])[] | {id: .pluginId, alert, risk}] | unique' >"$fixture/alerts.json"
cat "$fixture/alerts.json"
jq -e 'all(.[]; .risk != "High" and .risk != "Medium")' "$fixture/alerts.json" >/dev/null
