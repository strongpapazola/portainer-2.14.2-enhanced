# Encrypted S3 backups

Backups to Amazon S3 or MinIO are optional. A new installation has no schedule and makes no S3 calls. Only Portainer administrators can read status, change a schedule or request an upload. Demo mode disables backups.

## Set up the destination

1. Create a private bucket. Grant a dedicated identity only `s3:PutObject` for the chosen prefix. Configure retention, versioning and access controls on the bucket.
2. Create a secret outside Portainer's data directory and mount it read-only into the server container. Restrict its permissions to the server process. Use a single UTF-8 JSON file up to 64 KiB with this structure. Replace every placeholder before enabling backups.

   ```json
   {
     "region": "us-east-1",
     "bucket": "example-backups",
     "prefix": "portainer/hub",
     "accessKeyId": "<access key ID>",
     "secretAccessKey": "<secret access key>",
     "password": "<unique high-entropy backup password>"
   }
   ```

   For MinIO add `"endpoint": "https://minio.example.org:9000"`. Use an HTTPS origin without a path, credentials or query. The server verifies the certificate against its trusted roots and refuses redirects. The default destination is `https://s3.<region>.amazonaws.com`. Temporary credentials can include `sessionToken`. The optional prefix accepts letters, digits, underscores, dots, hyphens and slashes. Use a relative path without dot segments.
3. Set `PORTAINER_BACKUP_S3_FILE=/run/secrets/portainer-backup.json` to the absolute path of this mount and restart the server. Keep the actual credentials and password out of stack definitions, Portainer's data volume, environment values and the database. Keep an independent copy of the password in a password manager. The server rereads the file on every run, so retain passwords for older archives after rotation.
4. Open **Settings > Backup Portainer > Store in S3**. Choose **Back up now** to check connectivity and permissions. A valid configuration alone does not verify connectivity. Check the completion timestamp and result. Test a restore in an isolated installation.
5. To automate uploads, enable **Schedule automatic backups**, enter a five-field cron rule in UTC, then choose **Save schedule**. For example, `0 2 * * *` runs daily at 02:00 UTC. Turn the switch off and save to disable the schedule. An in-progress upload continues.

## Operation and recovery

The server stores only the enabled switch and cron rule in `backup-s3-schedule.json` in the data directory. This file is excluded from archives. The last S3 result is in memory and resets on restart. A missing or invalid secret prevents uploads. Restoring a missing secret allows the existing enabled schedule to resume. Overlapping ticks are skipped. A manual upload or local download during a backup returns HTTP 409. Missed runs are not replayed.

Each upload uses a single path-style, AWS Signature Version 4 signed PUT with a 10-minute network timeout and a 5 GiB size limit. Object names use `portainer-backup_<UTC timestamp>.tar.gz.encrypted`. Provide enough space for a temporary snapshot, compressed archive and encrypted copy under the data directory. Protect that volume and check for leftover temporary files after an unexpected shutdown.

Download an object using a separate identity with read access. Use Portainer's normal restore flow on an uninitialized instance and provide the password used for that archive. New password-protected local and S3 archives use authenticated age v1 encryption with a fresh salt and file key for each backup. Restore them with this fork or decrypt them with age before using a compatible older version. The Hub also accepts trusted legacy Portainer archives, which lack authentication. Encrypted Bolt databases retain their original portainer.edb filename and require the original database key at startup, separate from the archive password. Restrict writes to the bucket and restore only trusted objects. Configure the destination and schedule separately on the restored server.

## Administrator API

- `GET /api/backup/s3/settings` and `GET /api/backup/s3/status` return configuration readiness, enabled state, cron rule, next run, progress, last completion time and sanitized failure status.
- `POST /api/backup/s3/settings` takes `{"Enabled":true,"Cron":"0 2 * * *"}` or `{"Enabled":false}`. Invalid schedules return HTTP 400. Enabling without valid configuration returns HTTP 409.
- `POST /api/backup/s3/execute` accepts an empty body or `{}`. HTTP 202 means the run started. Poll status until `Running` is false and inspect `Failed`, `TimestampUTC` and `Error`.

The API never accepts destination, credentials or encryption password for S3.
