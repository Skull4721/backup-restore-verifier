# Nightly job for Windows Task Scheduler: back up, prove the backup restores,
# apply retention, refresh the status page. Exits non-zero if anything failed.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)   # folder that holds brv.yaml

# Load KEY=VALUE lines from .env into this process (BRV_KEYS, BRV_PG_PASSWORD, ...)
if (Test-Path .env) {
    Get-Content .env | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
        $name, $value = $_ -split '=', 2
        [Environment]::SetEnvironmentVariable($name.Trim(), $value.Trim(), 'Process')
    }
}

$brv = if ($env:BRV) { $env:BRV } else { 'brv' }

& $brv backup --verify
$status = $LASTEXITCODE
if ($status -eq 0) {
    & $brv prune --yes      # only prune after a verified backup
    $status = $LASTEXITCODE
}
& $brv report --out brv-status.html
exit $status
