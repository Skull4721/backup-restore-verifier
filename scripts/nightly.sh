#!/usr/bin/env bash
# Nightly job: back up, prove the backup restores, apply retention, refresh the status page.
# Exit code is non-zero if anything failed, so cron's MAILTO or your monitoring notices.
set -uo pipefail
umask 077

cd "$(dirname "$0")/.." || exit 1            # folder that holds brv.yaml
BRV="${BRV:-brv}"

status=0
"$BRV" backup --verify || status=$?
if [ "$status" -eq 0 ]; then
  "$BRV" prune --yes || status=$?   # only prune after a verified backup
fi
"$BRV" report --out brv-status.html || { rc=$?; if [ "$status" -eq 0 ]; then status=$rc; fi; }
exit "$status"
