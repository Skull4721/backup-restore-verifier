# Scheduling nightly backups

The recommended nightly job is the same on every platform:

1. `brv backup --verify` — make a backup, then restore-test it straight away
2. `brv prune --yes` — apply retention, **only if step 1 passed**
3. `brv report --out brv-status.html` — refresh the status page

`scripts/nightly.sh` (Linux/macOS) and `scripts/nightly.ps1` (Windows) do exactly this.
Both exit non-zero when anything fails, and `brv` sends webhook/email alerts itself, so a
failure is reported even if nobody reads the scheduler's logs.

Every backup gets verified on the night it is made. That matters for retention: `prune`
never deletes a backup whose verification has not completed, so unverified backups pile up
(on purpose) until someone looks.

## Secrets

Put secrets in a `.env` file next to `brv.yaml` (see `.env.example`) and restrict it to
the account that runs the job:

```bash
chmod 600 .env keys.txt          # Linux/macOS
```

```powershell
# Windows: only the service account and Administrators can read the file
icacls .env /inheritance:r /grant:r "BACKUPSVC:(R)" "Administrators:(F)"
```

Keep a copy of the encryption keys **somewhere other than the backup storage** (a password
manager or a sealed envelope in the office safe). Without the key, the backups are useless.

## Linux / macOS: cron

```cron
# m  h  dom mon dow  command
30   1  *   *   *    /opt/brv/scripts/nightly.sh >> /var/log/brv.log 2>&1
```

* Run it as a dedicated user, not root.
* `BRV=/opt/brv/.venv/bin/brv` in the crontab line (or in `.env`) if `brv` is not on PATH.
* Pick a time after the business closes and before the off-site sync (if any) runs.
* With `MAILTO=it@example.com` at the top of the crontab, cron also emails any output.

On systemd machines a timer works the same way:

```ini
# /etc/systemd/system/brv.service
[Service]
Type=oneshot
User=brv
ExecStart=/opt/brv/scripts/nightly.sh

# /etc/systemd/system/brv.timer
[Timer]
OnCalendar=*-*-* 01:30
Persistent=true            # run at boot if the machine was off at 01:30

[Install]
WantedBy=timers.target
```

## Windows: Task Scheduler

From an elevated PowerShell prompt (adjust paths and the account):

```powershell
$action  = New-ScheduledTaskAction -Execute "powershell.exe" `
           -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\brv\scripts\nightly.ps1"' `
           -WorkingDirectory "C:\brv"
$trigger = New-ScheduledTaskTrigger -Daily -At 1:30am
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4)
Register-ScheduledTask -TaskName "brv nightly backup" -Action $action -Trigger $trigger `
    -Settings $settings -User "OFFICE\backupsvc" -Password (Read-Host "Password") -RunLevel Limited
```

Or with the classic command:

```bat
schtasks /Create /TN "brv nightly backup" /SC DAILY /ST 01:30 /RU OFFICE\backupsvc /RP ^
  /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\brv\scripts\nightly.ps1"
```

* `-StartWhenAvailable` runs a missed job when the PC comes back on.
* Task Scheduler's "Last Run Result" shows the exit code: `0x0` is success, `0x1` means a
  restore test failed, `0x3` means the backup itself failed (see the README for all codes).
* Set `postgres.bin_dir` in `brv.yaml` to e.g. `C:/Program Files/PostgreSQL/16/bin`.

## Checking that the schedule itself works

A job that silently stops running is the most common backup failure. Two guards:

* `verification.rpo_target_hours` fails the restore test when the newest backup is older
  than the target, so a skipped night shows up the next time anything runs.
* Point an external "dead man's switch" monitor (for example a heartbeat URL from your
  uptime monitoring service) at the webhook with `notifications.on_success: true`: it
  alerts you when the success message stops arriving.
