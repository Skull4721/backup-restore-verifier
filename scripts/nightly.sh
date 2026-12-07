#!/usr/bin/env bash
# Nightly job: back up, prove the backup restores, apply retention, refresh the status page.
# Exit code is non-zero if anything failed, so cron's MAILTO or your monitoring notices.
set -uo pipefail

cd "$(dirname "$0")/.."            # folder that holds brv.yaml
if [ -f .env ]; then
  set -a; . ./.env; set +a          # BRV_KEYS, BRV_PG_PASSWORD, BRV_WEBHOOK_URL, ...
fi
BRV="${BRV:-brv}"

status=0
"$BRV" backup --verify || status=$?
if [ "$status" -eq 0 ]; then
  "$BRV" prune --yes || status=$?   # only prune after a verified backup
fi
"$BRV" report --out brv-status.html || true
exit "$status"
