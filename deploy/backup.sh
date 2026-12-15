#!/usr/bin/env bash
set -euo pipefail
umask 077
script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
: "${BACKUP_MOUNT:?Set BACKUP_MOUNT to a separate mounted destination}"
: "${AGE_RECIPIENT:?Set AGE_RECIPIENT to the public age recipient}"
[[ "$BACKUP_MOUNT" == /* && "$BACKUP_MOUNT" != / ]]
mountpoint -q -- "$BACKUP_MOUNT"
require_pq="${AGE_REQUIRE_PQ:-0}"
if [[ "$require_pq" != 0 && "$require_pq" != 1 ]]; then
  printf '%s\n' 'Set AGE_REQUIRE_PQ to 0 or 1.' >&2
  exit 1
fi
backup_prefix=tihaya-forma
if [[ "$AGE_RECIPIENT" == age1pq1* ]]; then
  backup_prefix=tihaya-forma-pq
elif [[ "$require_pq" == 1 ]]; then
  printf '%s\n' 'A hybrid age1pq1 recipient is required.' >&2
  exit 1
fi
if [[ "${1:-}" == check ]]; then
  pattern='tihaya-forma-*.sqlite.age'
  if [[ "$require_pq" == 1 ]]; then pattern='tihaya-forma-pq-*.sqlite.age'; fi
  if [[ -z "$(find "$BACKUP_MOUNT" -maxdepth 1 -type f -name "$pattern" -mmin -1440 -print -quit)" ]]; then
    logger -p daemon.err -t tihaya-forma-backup 'No encrypted off-site backup in the last 24 hours.'
    exit 1
  fi
  exit 0
fi
: "${STATE_DIRECTORY:?Run with the systemd backup unit}"
work="$(mktemp -d "$STATE_DIRECTORY/snapshot.XXXXXXXX")"
partial=
cleanup() {
  [[ -z "$partial" ]] || rm -f -- "$partial"
  find "$work" -depth -delete
}
trap cleanup EXIT
chown tihaya-forma:tihaya-forma "$work"
"$script_dir/manage-service.sh" backup:create "$work"
shopt -s nullglob
snapshots=("$work"/snapshot-*/studio.sqlite)
[[ "${#snapshots[@]}" -eq 1 ]]
partial="$(mktemp --tmpdir="$BACKUP_MOUNT" .tihaya-forma.XXXXXXXX)"
chmod 0600 "$partial"
age --encrypt --recipient "$AGE_RECIPIENT" --output "$partial" "${snapshots[0]}"
test -s "$partial"
sync -f "$partial"
suffix="$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$partial" | cut -d. -f3)"
mv -T -- "$partial" "$BACKUP_MOUNT/$backup_prefix-$suffix.sqlite.age"
sync -f "$BACKUP_MOUNT"
logger -t tihaya-forma-backup 'Encrypted off-site backup published.'
