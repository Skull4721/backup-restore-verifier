# Nightly job for Windows Task Scheduler: back up, prove the backup restores,
# apply retention, refresh the status page. Exits non-zero if anything failed.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)   # folder that holds brv.yaml

$brv = if ($env:BRV) { $env:BRV } else { 'brv' }

& $brv backup --verify
$status = $LASTEXITCODE
if ($status -eq 0) {
    & $brv prune --yes      # only prune after a verified backup
    $status = $LASTEXITCODE
}
& $brv report --out brv-status.html
if ($status -eq 0) { $status = $LASTEXITCODE }
exit $status
