# dmarc-sentinel

Lightweight, self-hosted DMARC monitoring with automatic alerts.

`dmarc-sentinel` pairs [parse-dmarc](https://github.com/dmarcguardhq/parse-dmarc)
(IMAP ingestion → SQLite → built-in web dashboard) with a small rule-based
notifier that watches your DMARC aggregate reports and tells you — on Discord,
by email, or both — when something looks wrong: a new sending source outside
your allowlist, a trusted sender failing DMARC, compliance dropping below a
threshold, or reports going silent. A weekly recap keeps you informed without
requiring you to open a dashboard.

No Elasticsearch, no Grafana, no SaaS. The whole stack runs in roughly
50–100 MB of RAM and is happy on a Raspberry Pi.

## Architecture

```
                DMARC aggregate reports (RUA)
                          │
                          ▼
              ┌───────────────────────┐
              │  IMAP mailbox         │  e.g. dmarc-reports@example.com
              └───────────┬───────────┘
                          │ IMAP (TLS)
                          ▼
              ┌───────────────────────┐
              │  parse-dmarc (pinned) │  SQLite storage + web dashboard
              │  http://127.0.0.1:8100│  (loopback default; bind a LAN IP to expose)
              └───────────┬───────────┘
                          │ local REST API
                          ▼
              ┌───────────────────────┐        ┌──────────────────┐
              │  dmarc-sentinel       │───────▶│  Discord webhook │
              │  notifier (this repo) │───────▶│  Email (SMTP)    │
              │                       │───────▶│  healthchecks.io │
              └───────────────────────┘        │  dead-man ping   │
                                               └──────────────────┘
```

## Alert rules

| Rule | Trigger | Re-alert |
|------|---------|----------|
| New source | A sending IP appears that is **not** in `allowlist.txt` | Once per IP |
| Known source failure | An **allowlisted** IP has DMARC failures (misconfigured trusted sender) | Once per IP per day |
| Compliance below threshold | Effective compliance rate under `compliance_threshold_percent` (default 90%) | Once per day |
| No reports | No aggregate report ingested for `no_report_days` (default 14) | Once per week |
| Weekly recap | Scheduled summary of the last 7 days | Once per week |

Notes on the semantics:

- **Effective compliance** prefers the *delivered* compliance rate
  (compliant ÷ delivered) over the raw rate. Blocked spoofing (`enforced`
  messages) would otherwise drag the number down and double-alert on top of
  the new-source rule, which already covers spoofing storms.
- Sources inside the allowlist are never marked as "seen": if you remove an
  IP from the allowlist later, it will alert again as a new source.
- A fresh install does not cry wolf: the no-report rule measures from the
  first successful evaluation cycle, not from midnight.
- All rules can be toggled independently in `config.json`.

## Quick start

Prerequisites: Docker with the Compose plugin, and a mailbox that receives
DMARC aggregate reports (set the `rua=` tag in your DMARC record to a mailbox
you control).

```bash
git clone https://github.com/RikiCatte/dmarc-sentinel.git
cd dmarc-sentinel

# 1. Create your configuration files
cp .env.example .env
cp config.json.example config.json
cp allowlist.txt.example allowlist.txt
# edit .env and config.json (see the reference tables below), then add your
# real sending sources to allowlist.txt (the template ships empty)

# 2. Prepare the data directories
#    (parse-dmarc runs as an unprivileged uid and needs a writable bind mount)
mkdir -p data/parse-dmarc data/geoip
chmod 777 data data/parse-dmarc data/geoip

# 3. Launch
docker compose up -d --build

# 4. Verify
docker compose ps
docker compose logs -f parse-dmarc   # watch the startup gate, then the first IMAP fetch/backfill
```

The dashboard is published on port `8100`. By default it binds to
`127.0.0.1` (loopback only), because parse-dmarc has no authentication. To
reach it from your LAN, set `DMARC_DASHBOARD_BIND` in `.env` to a LAN IP
(e.g. `192.168.4.2`), or use an SSH tunnel (`ssh -L 8100:127.0.0.1:8100
your-server`). **Never expose it to the internet as-is.**

Test your notification channels at any time:

```bash
docker compose exec notifier python -m dmarc_sentinel --test
```

## Configuration

Two files, one per concern. **Neither is committed**; both have examples in
the repository.

### `.env` — secrets and container-injected variables

| Variable | Required | Description |
|----------|----------|-------------|
| `IMAP_HOST` | yes | IMAP server receiving the DMARC reports |
| `IMAP_PORT` | yes | IMAP port (usually `993`) |
| `IMAP_USERNAME` | yes | Mailbox address, e.g. `dmarc-reports@example.com` |
| `IMAP_PASSWORD` | yes | Mailbox password (consider a dedicated account) |
| `IMAP_PROCESSED_MAILBOX` | no | Folder where processed messages are moved (created automatically; empty = leave them in INBOX marked as read) |
| `SMTP_USERNAME` | for email alerts | SMTP login user (often the sender address) |
| `SMTP_PASSWORD` | for email alerts | SMTP password / app password (see below) |
| `DISCORD_WEBHOOK_URL` | for Discord | Discord webhook URL (channel → Integrations → Webhooks). Empty disables Discord |
| `MAXMIND_LICENSE_KEY` | optional | Only used by `scripts/download-geoip.py`, never at runtime |
| `HEALTHCHECK_PING_URL` | optional | healthchecks.io-style dead-man ping URL. Empty disables the ping |
| `DMARC_DASHBOARD_BIND` | optional | Host IP the dashboard binds to (default `127.0.0.1`; set a LAN IP to expose it locally) |

### `config.json` — operational settings

| Key | Default | Description |
|-----|---------|-------------|
| `parse_dmarc_url` | `http://parse-dmarc:8080` | parse-dmarc API base URL (compose service name) |
| `domain` | `""` | Your domain, included in alert/recap titles (e.g. `example.com`) |
| `notify.discord_enabled` | `true` | Send alerts to the Discord webhook |
| `notify.email_enabled` | `false` | Send alerts by email |
| `smtp.host` | — | SMTP server, e.g. `smtp.gmail.com` |
| `smtp.port` | `587` | SMTP port |
| `smtp.security` | `starttls` | `starttls`, `ssl` or `none` |
| `smtp.from` | — | Envelope sender address |
| `alert_email_to` | — | Alert recipient |
| `rules.new_source_enabled` | `true` | New-source-outside-allowlist rule |
| `rules.known_source_failure_enabled` | `true` | Allowlisted-sender-failure rule |
| `rules.compliance_enabled` | `true` | Compliance threshold rule |
| `rules.compliance_threshold_percent` | `90` | Alert below this percentage |
| `rules.no_report_enabled` | `true` | Silence rule |
| `rules.no_report_days` | `14` | Alert after this many silent days |
| `recap.enabled` | `true` | Weekly recap |
| `recap.weekday` | `monday` | Recap day (`monday` … `sunday`) |
| `recap.hour` | `8` | Earliest recap hour (local time) |
| `check_hour` | `8` | Hour of the daily evaluation cycle (local time) |
| `timezone` | `UTC` | IANA timezone for scheduling, e.g. `Europe/Rome` |
| `allowlist_file` | `/config/allowlist.txt` | Path inside the container (mounted from the repo) |
| `geoip_db_path` | `/geoip/GeoLite2-Country.mmdb` | Optional offline GeoIP database |

The notifier validates the configuration at startup and exits with a clear
error when something is inconsistent (for example Discord enabled without a
webhook URL). When `email_enabled` is true but `SMTP_PASSWORD` is empty,
email notifications are disabled with a warning and everything else keeps
working.

## Email notifications

Email works with **any SMTP provider that supports authentication**. For
personal providers such as Gmail or Outlook you usually need an *app
password* rather than your account password (Gmail: enable 2-Step
Verification, then create an app password under Security). Put it in
`SMTP_PASSWORD` in `.env`. Host, port and security mode are configurable, so
a local relay or a transactional provider works too.

## The allowlist

`allowlist.txt` lists the sending sources you trust (one IP or CIDR per
line, `#` starts a comment). It drives two rules:

- an IP **outside** the list alerts once as a possible spoofing attempt;
- an IP **inside** the list that fails DMARC alerts as a misconfigured
  trusted sender.

Start from the committed template with `cp allowlist.txt.example
allowlist.txt` (the real file is gitignored). The template ships empty on
purpose: add the IPs/CIDRs of your own infrastructure and legitimate
senders as you discover them.

## GeoIP (optional)

Alerts can include the country of a sending IP using an offline GeoLite2
database. One-time setup:

```bash
MAXMIND_LICENSE_KEY=your-key python3 scripts/download-geoip.py
```

This writes `data/geoip/GeoLite2-Country.mmdb` (gitignored). Without the
database everything still works; alerts simply omit the country.

## Dead-man switch (healthchecks)

If `HEALTHCHECK_PING_URL` is set, the notifier pings it on every loop wake
(every 10 minutes), so the check is a true heartbeat: it goes down only if
the notifier stops pinging. Create a check on your
[healthchecks](https://healthchecks.io) instance with a **timeout of about
15 minutes** and a **grace of about 10 minutes** (marked down after roughly
25 minutes without a ping), then use its ping URL. You get alerted when the
whole pipeline stops — including parse-dmarc itself, whose API the notifier
depends on.

Note: parse-dmarc runs from a wrapper image that adds a Docker healthcheck
(probing its own API); see the startup gate section below. Container crashes
are covered by `restart: unless-stopped`.

## Startup dependency gate

Both containers refuse to do any work until their blocking dependencies are
up and working. While waiting they log a warning every 15 seconds and retry,
and the notifier holds back its heartbeat file, so Docker reports the
container as **unhealthy** instead of silently half-working.

| Container | Blocking (startup waits) | Warning only (never blocks) |
|-----------|--------------------------|------------------------------|
| parse-dmarc | IMAP server reachable and `IMAP_USERNAME`/`IMAP_PASSWORD` accepted (login + INBOX select) | — |
| notifier | parse-dmarc API (`parse_dmarc_url`), Discord webhook (when `discord_enabled`), SMTP login (when `email_enabled`) | GeoIP database missing, healthcheck ping failure |

The parse-dmarc gate lives in `scripts/parse-dmarc-gate.py`, shipped in a
thin wrapper image (`parse-dmarc.Dockerfile`) around the upstream distroless
binary: it polls IMAP, then `exec`s the real binary — so the running process
is exactly upstream parse-dmarc. Secrets (IMAP/SMTP passwords, webhook URL)
are never logged. Probes that succeed are cached and not repeated; a
dependency that comes back later is picked up within seconds without a
container restart.

## Operations

| Task | Command |
|------|---------|
| Logs | `docker compose logs -f notifier` / `... parse-dmarc` |
| Test channels | `docker compose exec notifier python -m dmarc_sentinel --test` |
| Restart | `docker compose restart` |
| Update parse-dmarc | Bump the pinned tag in `compose.yaml`, then `docker compose up -d` |
| State | `data/notifier-state.db` (SQLite: seen sources, alert log, schedule) |
| Dashboard | `http://127.0.0.1:8100` (set `DMARC_DASHBOARD_BIND` for LAN) |

The notifier wakes every 10 minutes, writes a heartbeat file (used by the
Docker healthcheck), pings the dead-man URL, and runs one evaluation cycle
per day at `check_hour`. A failed cycle is retried every 10 minutes until it
succeeds, so a temporary parse-dmarc outage delays alerts but never loses
them.

## Multiple domains

The notifier is per-mailbox: point `IMAP_USERNAME` at a mailbox that
receives reports for one domain (or several — parse-dmarc aggregates
everything in the mailbox). For a second domain, run a second instance with
its own `config.json`, `allowlist.txt` and data directory, or simply add the
domain's reports to the same mailbox and adjust the allowlist accordingly.

## Contributing

Pull requests are welcome — new alert rules, additional notification
providers (Telegram, Matrix, ntfy, …), better GeoIP handling, documentation
fixes. Please keep the code standard-library-only where possible, run
`ruff format . && ruff check . && pytest` before submitting, and open an
issue first for large changes.

## Credits

- [parse-dmarc](https://github.com/dmarcguardhq/parse-dmarc) by
  [dmarcguardhq](https://github.com/dmarcguardhq) — IMAP ingestion, storage
  and dashboard (Apache-2.0).
- [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2) — free offline IP
  geolocation (CC BY-SA 4.0; attribution required when redistributing the
  database).
- [healthchecks](https://healthchecks.io) — dead-man switch pattern.

## License

[MIT](LICENSE) — Copyright (c) 2026 Riccardo Catelani. If you reuse this
project, please keep the copyright notice and credit the author.
