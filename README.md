# Arkser Database Agent (`db-agent`)

Automatic, encrypted MySQL and MariaDB backups for your game server.

`db-agent` runs as a Windows service or Linux `systemd` service. It compresses each backup of your local database, encrypts it with AES-256-GCM before upload, and reports its status to your Arkser dashboard.

- **Outbound-only:** No inbound ports to open; works behind NAT and dynamic IPs.
- **Zero-lock InnoDB dumps:** Uses `--single-transaction`, low process priority, and I/O throttling to avoid game-server lag.
- **Least-privilege access:** Uses a dedicated read-only backup account; database credentials never leave your server.
- **Encrypted before upload:** Backups are compressed (`zstd` or `gzip`) and encrypted locally before leaving your machine.
- **Safe auto-updates:** Signed releases verify Ed25519 signatures and SHA-256 checksums before replacing the binary, with automatic rollback.

---

## Contents

- [Requirements](#requirements)
- [Quickstart](#quickstart)
- [Commands](#commands)
- [Backups & schedules](#backups--schedules)
- [Restoring a backup](#restoring-a-backup)
- [Updating `db-agent`](#updating-db-agent)
- [Security & privacy](#security--privacy)
- [Files & logs](#files--logs)
- [Troubleshooting](#troubleshooting)
- [Building from source](#building-from-source)

---

## Requirements

| Requirement | Supported |
| --- | --- |
| **OS** | Windows (`amd64`), Linux (`amd64` / `arm64` with `systemd`) |
| **Database** | Local MySQL 5.7+ or MariaDB 10.3+ (loopback TCP) |
| **Dump client** | Matching `mysqldump` or `mariadb-dump` (same family and major version, minor >= server) |
| **Permissions** | Administrator on Windows; `root` / `sudo` on Linux |
| **Network** | Outbound HTTPS to Arkser, backup storage, and GitHub Releases |
| **Disk space** | Free space for temporary transfer chunks plus at least 256 MiB reserve |

---

## Quickstart

### 1. Add your database to Arkser

In the Arkser dashboard, open your team's **Databases** page and add your database. Select your server's operating system and copy the install command.

### 2. Run the installer

Run the command on the server that hosts your database:

- **Windows:** Open 64-bit PowerShell as Administrator and paste the command.
- **Linux** (`amd64` / `arm64` with `systemd`): Open a terminal as a user with `sudo` access and paste the command.

> If the command includes your one-time setup token (`-AuthToken` on Windows or `--auth` on Linux), keep it private. Don't share the command or record your screen while running it.

### 3. Follow the setup prompts

1. **Connect to Arkser:** Paste your one-time setup token if prompted. The agent registers and starts its background service immediately.
2. **Connect your database:** Paste a connection string or enter the host, port, username, password, and application database name manually:
   ```text
   mysql://user:password@127.0.0.1:3306/es_extended?charset=utf8mb4&connectionLimit=50
   mysql://root@localhost/qbcore
   server=127.0.0.1;port=3306;database=es_extended;userid=root;password=secret
   ```
   - Already have a dedicated backup login? Enter it directly. If you enter an admin login instead (including a passwordless local `root`), `db-agent` offers to create a read-only `db_agent_backup` user with a strong random password. Admin credentials are never saved.
   - If someone else manages your database, ask them for a dedicated backup login for your game database. Enter that login here; `db-agent` detects the server automatically and tells you if any backup permissions are missing.
   - `connectionLimit` is safely ignored; `ssl=true` requires verified TLS with a local PEM CA file.
3. **Dashboard restores (optional):** Backups don't require restore access. At the restore prompt, enter `?` for manual help with a separate restore account, or press Enter to skip. If the agent cannot verify the server engine, version, or grant settings, it won't show account SQL. On MySQL 8+, `SELECT @@GLOBAL.partial_revokes;` must confirm that `partial_revokes` is off. If it is on or cannot be verified off, use backups only; don't change the setting to enable restores. If your administrator prepares the restore account separately, run `db-agent configure --restore-access` and choose **Use an existing restore account** to verify and explicitly authorize it without giving the agent an admin login. Never reuse the backup login for restores.
4. **Dump tool check:** `db-agent` checks for a compatible `mariadb-dump` or `mysqldump`. On Windows, it can locate existing installations in `Program Files` and offer to add them to System `PATH`; on Linux, it can offer to install `mariadb-client` or `mysql-client`.

### 4. Finish in the dashboard

Return to your database page in Arkser. If Arkser has saved a copy of your recovery key, click **Finish setup** without copying or pasting the key. If you're keeping your own copy, save the file shown in the dashboard somewhere safe off the server and confirm it there.

If database setup was interrupted, run `db-agent configure` to resume. After fixing local issues, run `db-agent test` to verify setup, then finish or retry in the dashboard. You don't need to create a new key. Check **Backups** to confirm your first backup completed. After setup, `db-agent backup --now` can also run a backup on demand.

---

## Commands

Run commands in **PowerShell as Administrator** on Windows, or with **`sudo`** on Linux. Pass `--config <path>` if you use a custom config location.

```sh
db-agent status                       # Show last backup result and next scheduled run
db-agent test                         # Run full self-diagnostics (DB, grants, dump tool, key, API)
db-agent backup --now                 # Run a backup immediately and wait for upload
db-agent configure                    # Change saved database settings or restore access
db-agent configure --restore-access   # Enable, check, or repair dashboard restore access
db-agent configure --key              # Confirm your recovery key in the terminal
db-agent update check                 # Check whether a signed update is available
db-agent update now                   # Download, verify, and install the latest signed update
db-agent start | stop                 # Start or stop the background service
db-agent uninstall                    # Remove the service (keeps config.yaml and encryption.key)
db-agent version                      # Print the installed version
```

> **Windows PATH note:** The Windows installer adds `C:\Program Files\db-agent` to your System `PATH`. Any PowerShell windows that were already open need to be reopened before `db-agent` works without the full path.

---

## Backups & schedules

- **Managing settings:** Change your backup schedule (Hourly, Every 6 hours, Every 12 hours, Daily, or custom 5-field cron), retention days, compression (`zstd` / `gzip`), I/O throttling, and auto-updates from your database's **Settings** tab in Arkser. Changes apply automatically on the agent's next heartbeat (within 60 seconds) without restarting.
- **Local time:** Cron expressions run in the server's local timezone.
- **No overlap:** Only one backup, transfer recovery, or restore runs at a time. Overlapping scheduled ticks are skipped rather than queued.
- **Large databases:** Backups stream through compression and encryption and use multipart uploads for larger databases while keeping at least 256 MiB of free disk headroom.
- **Consistency note:** Logical dumps use `--single-transaction`, which gives a consistent snapshot for InnoDB tables without locking them. Nontransactional tables and concurrent schema changes (`ALTER TABLE`) during a dump are not covered by the snapshot.

---

## Restoring a backup

### Option 1: Dashboard restore (isolated database)

If you enabled restore access during setup (or via `db-agent configure --restore-access`), open **Backups** in the Arkser dashboard and click **Restore** on any completed backup.

- The agent downloads and decrypts the backup automatically using its local key.
- It imports into a **brand-new isolated database** (`fm_restore_*`) so your live game database is never overwritten.
- Once verified, inspect the restored database and switch your server over when you're ready.
- Supports standard InnoDB tables, views, and row triggers (with destination-confined references and restricted definers). Backups containing unsupported SQL constructs (such as stored routines or events) fail safely before writing anything — use CLI SQL recovery below for those.

### Option 2: CLI & offline SQL recovery

Recover a verified `.sql` dump file without touching any database:

```sh
# Download and decrypt using the installed agent's local key
db-agent restore --backup-id <id> --output ./recovered.sql

# Decrypt an already-downloaded .dbak file using the installed agent's local key
db-agent restore --file ./backup.dbak --output ./recovered.sql
```

#### Recovering on a replacement server (offline)

If your original server is gone, download a retained `.dbak` file from **Backups** in the dashboard. Use your own copy of the recovery key. If Arkser stores a copy, an organization owner can download it from **Settings → Download recovery key**.

Offline recovery needs only the `db-agent` executable, the `.dbak` file, and the key file — no enrollment or internet connection required. First lock down the key file's permissions:

**Linux / macOS:**

```sh
chmod 600 ./recovery.key
db-agent restore --file ./backup.dbak --key-file ./recovery.key --output ./recovered.sql
```

**Windows (PowerShell as Administrator in the folder with both files):**

```powershell
$path = (Resolve-Path -LiteralPath '.\recovery.key').Path
$acl = Get-Acl -LiteralPath $path
$acl.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)', [System.Security.AccessControl.AccessControlSections]::Access)
Set-Acl -LiteralPath $path -AclObject $acl
& 'C:\Program Files\db-agent\db-agent.exe' restore --file .\backup.dbak --key-file $path --output .\recovered.sql
```

> **Safety reminder:** `db-agent restore` produces a `.sql` file — it does **not** import it into your database. Because dumps include `CREATE DATABASE` and `USE` statements, always import recovered SQL into an isolated test/restore server first, and delete the plaintext `.sql` file when you're done.

---

## Updating `db-agent`

When **Automatic agent updates** (`auto_update: true`) is enabled, `db-agent` checks GitHub Releases on startup and every 24 hours. Before replacing the executable, it verifies the Ed25519 signature and SHA-256 checksum, swaps the binary atomically, restarts the service, and rolls back automatically if startup fails.

To check or update manually at any time:

```sh
db-agent update check
db-agent update now
```

Updates never touch your `config.yaml`, `encryption.key`, or database users.

<details>
<summary>Upgrading from v0.1.0 on Windows (before automatic GitHub release discovery)</summary>

Copy just the HTTPS URL ending in `/install/database.ps1` from the Arkser dashboard's Windows install command. In **64-bit PowerShell as Administrator**, download the installer before stopping the service. Your `config.yaml` and `encryption.key` in `C:\ProgramData\db-agent\` stay untouched:

```powershell
$installerUrl = Read-Host 'Windows installer URL'
$installer = [scriptblock]::Create((irm $installerUrl -ErrorAction Stop))
```

Once the download succeeds, run:

```powershell
db-agent stop
Rename-Item 'C:\Program Files\db-agent\db-agent.exe' 'db-agent.exe.v0.1.0.bak'
& $installer -ServiceOnly
```

</details>

---

## Security & privacy

### What leaves your server

| Stays on your server | Sent to Arkser |
| --- | --- |
| Database passwords & connection strings | Encrypted backup files (`.dbak`, AES-256-GCM) |
| Plaintext SQL dumps | Agent metadata (OS, arch, version, hostname, DB engine/version) |
| Local `config.yaml` and `db_agent_backup` credentials | Heartbeat status, backup size/duration/checksum, classified error messages |
| Local `encryption.key` (unless managed copy is enabled) | Encrypted recovery key copy *(only if enabled; see below)* |

### Recovery key options

- **Managed copy (default for new databases):** The original key stays on your server and is used for all normal backups and restores. `db-agent` also uploads an encrypted copy to Arkser so an organization owner (after a fresh sign-in) can download it even if the original server is lost. Holding a copy means Arkser can decrypt your backups; you can opt out when creating a database.
- **Self-managed (opt-out):** The key never leaves your server. Save a copy of `encryption.key` in a password manager or off-server storage — if both the server and your copy are lost, backups cannot be decrypted.
- For existing self-managed databases, an organization owner can opt in later from **Settings → Store a copy with Arkser** without changing the key or affecting existing backups.

---

## Files & logs

| Item | Windows | Linux |
| --- | --- | --- |
| **Executable** | `C:\Program Files\db-agent\db-agent.exe` | `/opt/db-agent/db-agent` (symlinked at `/usr/local/bin/db-agent`) |
| **Config** | `C:\ProgramData\db-agent\config.yaml` | `/etc/db-agent/config.yaml` |
| **Recovery key** | `C:\ProgramData\db-agent\encryption.key` | `/etc/db-agent/encryption.key` |
| **Service name** | `db-agent` (LocalSystem) | `db-agent.service` (`systemd`, root) |
| **Runtime logs** | Event Viewer → Application (source `db-agent`) | `journalctl -u db-agent` |

Look for `db-agent operation failed` in runtime logs. The structured entry can show the operation, fixed state filename, OS error number, HTTP status, or dump process exit code. It does not include raw errors, state contents, credentials, or signed URLs.

On Windows, the service configures two restart attempts after failure (after 30 and 60 seconds) when no recovery actions have been configured. After the second attempt, Windows takes no further action until the failure count resets after 24 hours without a failure. The agent keeps existing recovery actions. Windows may require a reboot for the setting that handles non-crash failures to take effect. Check the configured policy with `sc.exe qfailure db-agent` and `sc.exe qfailureflag db-agent`.

Keep `config.yaml` and `encryption.key` restricted (`0600` on Linux, SYSTEM/Administrators-only on Windows) and never paste them into support tickets or chat.

---

## Troubleshooting

| Issue | What to do |
| --- | --- |
| **`mysqldump` / `mariadb-dump` not found** | Install the client tools matching your server's family and major version. On Windows, add the `bin` folder (e.g. `C:\Program Files\MariaDB 11.4\bin`) to **System** `PATH`, then run `db-agent test` (or restart the service with `db-agent stop` && `db-agent start`). |
| **Setup interrupted partway through** | Rerun `db-agent install` (or `db-agent configure` if already registered). Do **not** delete `config.yaml` or `encryption.key` — existing enrollment and keys are preserved automatically. |
| **Backup permissions are missing** | Run `db-agent configure` to check the backup login locally. Ask your DBA to apply only the missing grants and follow the safeguards shown. Don't add backup permissions to your game login or a write-capable account; use a separate login with direct grants on the exact selected database. If no runnable grants are shown, have your DBA verify the scope, account, and server settings locally. Leave setup open and choose **Recheck this same login** after the fix; the recheck doesn't ask for your password again or change SQL. Then run `db-agent test`. |
| **Agent shows offline / stale in dashboard** | Check `db-agent status` and `db-agent test`. On Windows, ensure the `db-agent` service is running (`db-agent start`). Check outbound HTTPS firewall rules. |
| **Cannot read `recovery.key` on Windows** | Downloaded files inherit your user's ACL. Run the `Set-Acl` snippet in [Recovering on a replacement server](#recovering-on-a-replacement-server-offline) in Admin PowerShell so only SYSTEM and Administrators have access. |
| **Permissions error running `db-agent` on Windows** | Open **64-bit** PowerShell using **Run as administrator**. |
| **Reconnecting a machine to a different database** | Run `db-agent uninstall` (this keeps your old config and key safe), move/archive `C:\ProgramData\db-agent` or `/etc/db-agent` elsewhere (keep `encryption.key` if you still need old `.dbak` files), then run the installer with the new setup token. |

---

## Building from source

Requires Go (see `.go-version`). Development builds default to version `dev` and skip automatic update checks.

```sh
make build      # Build for the current platform into bin/
make build-all  # Build static binaries for windows/amd64, linux/amd64, linux/arm64
make check      # Run go test ./... and go vet ./...
```

For local control-plane development, pass `--api-url` on first install (base URL without `/api/v1`):

```sh
./bin/db-agent install --api-url http://localhost:3000
```
