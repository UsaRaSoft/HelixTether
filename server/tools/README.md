# server/tools (samples for operating HelixServer)

## notify-limits.js (reads the logs and reports limit events to a webhook or by mail)

HelixServer writes one log line when a limit is reached (`limit_reached`) and when usage reaches 80% of a limit (`limit_near`). For each limit, at most one such line is written per `HELIX_RELAY_STATS_SEC` interval; the number of lines left out is given in `suppressed`. It also writes `log_file_capped` when the log file of the day reaches its maximum size. The server itself notifies nobody, so that it does not have to hold credentials for the destination. This script is a **sample** that reads the logs and sends notifications; operators are expected to adapt it to their own way of being notified.

- No dependencies (only the standard library of Node.js 20 or later). `npm install` is not needed.
- Input: the daily files in `HELIX_RELAY_LOG_DIR` (`helixserver-YYYY-MM-DD.log`, one JSON object per line). If your server logs only to journald, set `HELIX_RELAY_LOG_DIR` first.
- The position (file name and byte offset) is kept in a state file, and the next run continues from there. **The position advances only when sending succeeded** (after a failure, the next run sends the events again). A partially written line is left for the next run.
- The first run starts at the end of the newest file, so that old events are not sent in bulk (use `--from-start` to begin with the oldest file).
- For limit events, only the time, the name and value of the limit, the count at that moment and the number of suppressed lines are sent (these events never contain IP addresses or Probe IDs). The webhook body is `{text, content, source, events}`, which both Slack (`text`) and Discord (`content`) can read. `events` holds the log entries as they are, so check what an event contains before you add it to `HELIX_NOTIFY_EVENTS`.
- Mail is handed to the server's `sendmail` (the compatible command of an MTA such as postfix, exim or msmtp), so that the script does not have to hold SMTP credentials. For example, install `msmtp` and `msmtp-mta` and send through an existing mail server with an account used only for sending; the credentials are then only in `/etc/msmtprc`.
- For any other destination, change `send()`.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `HELIX_NOTIFY_WEBHOOK_URL` | none | URL of the webhook to notify. **Do not write it in a repository or in documents**; pass it in an environment file |
| `HELIX_NOTIFY_MAIL_TO` | none | Mail addresses to notify (comma separated). **Do not write them in a repository or in documents**. Either `HELIX_NOTIFY_WEBHOOK_URL` or `HELIX_NOTIFY_MAIL_TO` is required (if both are set, both are notified; if either fails, the position does not advance and the next run sends to both again) |
| `HELIX_NOTIFY_MAIL_FROM` | `helixserver@<host name>` | Sender. **Always set this when you use mail** (e.g. `notify@<a domain that passes SPF and DKIM>`). Receivers reject mail from the default host name address, or from a domain that is declared not to send or receive mail (null MX, `v=spf1 -all`, DMARC `p=reject`) |
| `HELIX_NOTIFY_SENDMAIL` | `/usr/sbin/sendmail` | Path of the sendmail-compatible command |
| `HELIX_NOTIFY_SENDMAIL_ARGS` | `["-t","-i"]` | Arguments for sendmail (JSON array; the recipients are read from the `To:` header of the message) |
| `HELIX_NOTIFY_LOG_DIR` | `/var/log/helixserver/prod` | Log directory |
| `HELIX_NOTIFY_STATE_FILE` | `./notify-limits.state.json` | Where the position is stored (a place that the user running the script can write to) |
| `HELIX_NOTIFY_EVENTS` | `limit_reached,limit_near,log_file_capped` | Events to report (comma separated) |
| `HELIX_NOTIFY_SOURCE` | name of the log directory | Name shown in the heading of the notification (e.g. `helix-stg`) |
| `HELIX_NOTIFY_MAX_LINES` | 20 | Maximum number of lines in one notification (only the count is given for the rest) |

### Usage

```sh
node notify-limits.js             # report new events
node notify-limits.js --dry-run   # print what would be sent without sending it (the position does not advance)
node notify-limits.js --summary   # print the highest concurrent counts (peaks in the stats events) and the number of limit events, one JSON line per day
```

Use `--summary` to review your limits: compare the usual peaks with the configured limits (`caps`).

### Where to put it

The examples below use `/opt/helixserver/tools/notify-limits.js` (owned by root, directory 0755, file 0644). If your way of updating the server deletes files it does not know (such as `rsync --delete`), include `tools/` in the update or keep the script outside `/opt/helixserver`.

### Example: run every 5 minutes with a systemd timer

The examples use the instance name `prod` and the user `helix`, as in `server/deploy/helixserver@.service`.

`/etc/helixserver/notify-prod.env` (root:helix, 0640; it contains the webhook URL and the mail addresses, so do not put it in a repository):

```sh
HELIX_NOTIFY_WEBHOOK_URL=(URL to notify; leave this line out if you only use mail)
HELIX_NOTIFY_MAIL_TO=(mail address to notify; leave this line out if you only use a webhook)
HELIX_NOTIFY_MAIL_FROM=(sender)
HELIX_NOTIFY_LOG_DIR=/var/log/helixserver/prod
HELIX_NOTIFY_STATE_FILE=/var/lib/helixserver-notify/prod.state.json
HELIX_NOTIFY_SOURCE=helix-prod
```

`/etc/systemd/system/helixserver-notify@.service`:

```ini
[Unit]
Description=HelixServer limit notifications (%i)

[Service]
Type=oneshot
User=helix
Group=helix
EnvironmentFile=/etc/helixserver/notify-%i.env
StateDirectory=helixserver-notify
ExecStart=/usr/bin/node /opt/helixserver/tools/notify-limits.js
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
```

`/etc/systemd/system/helixserver-notify@.timer`:

```ini
[Unit]
Description=HelixServer limit notifications every 5 minutes (%i)

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now helixserver-notify@prod.timer`. The script must run as a user that can read the log directory (`/var/log/helixserver/prod` is readable only by `helix`).

The unit above suits webhooks and `msmtp`. The `sendmail` of a local postfix or exim relies on setgid/setuid programs and writes to a queue under `/var/spool`; in that case remove `NoNewPrivileges=true` and add `ReadWritePaths=` for the queue directory (e.g. `ReadWritePaths=/var/spool/postfix`).

### Example: cron

```cron
*/5 * * * * helix . /etc/helixserver/notify-prod.env && /usr/bin/node /opt/helixserver/tools/notify-limits.js
```

This is the format of `/etc/crontab` and `/etc/cron.d/`. For cron, write the environment file with `export` before each variable, and create the directory of the state file yourself (writable by `helix`), because `StateDirectory=` works only with systemd.

### Tests

The tests are in `server/src/test/tools.test.ts` (part of `npm test`).
