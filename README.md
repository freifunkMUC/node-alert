# node-alert

Opt-in offline notifications for Freifunk node operators. Operators pick their nodes on a small web page and choose a channel: email, Telegram, Matrix, a webhook or an ntfy topic. The channel is verified before anything is sent. node-alert reads the `meshviewer.json` that [yanic](https://github.com/FreifunkBremen/yanic) writes and never contacts the nodes themselves.

## How it works

- **Subscribe:** search a node by name, node ID or MAC, then pick a channel. If the node is part of a mesh (WiFi or cable links to other nodes), its mesh partners are offered as well; the manage page lists partners that are not monitored yet. The confirmation goes out over that channel: a link by email, Matrix or webhook, or a deep link that starts the Telegram bot.
- **Confirm:** the confirm page needs a button press, so mail scanners that prefetch links cannot confirm by accident. Unconfirmed requests expire after 24 hours.
- **Alerts:** a node counts as offline once it has not been seen for `OFFLINE_AFTER`. Each node triggers one alert per outage and one message when it comes back.
- **Mass outages:** when many nodes of a domain go offline at the same time (gateway down, maintenance), alerts are suppressed. Data older than `STALE_AFTER` is ignored, so a dead collector does not mark every node as offline.
- **Firmware notices (optional):** with `FIRMWARE_MANIFEST_URL` set, subscribers can opt in (off by default, at subscribe time or on the manage page). A node qualifies when its autoupdater is off and the Gluon manifest of its branch lists a newer release for its model; with `FIRMWARE_OUTDATED_AFTER` nodes with the autoupdater on qualify too once the release is that old. One message per node and version. Nodes are matched by image name (the model in lower case, other characters as `-`); unknown models, versions that cannot be ordered (same release with a different suffix, e.g. `v2026.11.3` against `v2026.11.3-parker15`) and old or missing manifests never notify; odd manifest lines are skipped. Manifest signatures are not verified; redirects must stay on the manifest host. A notice that still fails after 10 cycles counts as sent for that version.
- **Manage and unsubscribe:** every message links to a manage page (add or remove nodes, send a test message, delete everything) and to an unsubscribe page. Emails also carry RFC 8058 one-click `List-Unsubscribe`. In Telegram, `/stop` and `/list` work as well.
- **Recover the manage link:** `/recover` sends the link again to an email address, Matrix ID or webhook URL. The answer is the same whether or not a subscription exists, and sending happens in the background, so it cannot be used to probe addresses. At most one message per address and hour (kept in memory as HMACs) and 10 requests per IP and hour. The link is not rotated. Telegram users send `/list` to the bot.

## Configuration

Everything is read from environment variables. `<NAME>_FILE` reads the value from a file instead.

| Variable | Default | |
|---|---|---|
| `BASE_URL` | – | public URL, required |
| `DATA_URL` | – | `meshviewer.json` URL, required |
| `DATA_KEY` | – | base64 key (≥32 bytes, `openssl rand -base64 32`) for encryption at rest, required; keep a copy in your password manager, without it the data is lost |
| `DB_PATH` | `/data/node-alert.sqlite3` | SQLite database |
| `SITE_NAME` | `Freifunk` | used in messages and pages |
| `NODE_URL` | – | map link, `{id}` is replaced by the node ID |
| `PRIVACY_URL`, `IMPRINT_URL` | – | footer links |
| `LOGO_FILE` | – | path to an SVG, PNG or WebP logo (≤512 KiB) shown in the page header |
| `FAVICON_FILE` | FFMUC icon | path to an ICO, SVG or PNG favicon (≤512 KiB) served at `/favicon.ico` |
| `TZ_NAME` | `Europe/Berlin` | time zone in messages |
| `POLL_INTERVAL` | `1m` | |
| `OFFLINE_AFTER` | `15m` | |
| `STALE_AFTER` | `10m` | |
| `MASS_OUTAGE_MIN`, `MASS_OUTAGE_RATIO`, `MASS_OUTAGE_WINDOW` | `10`, `0.2`, `10m` | suppress alerts when ≥ min and ≥ ratio of a domain's nodes went offline within the window |
| `MAX_NODES_PER_SUBSCRIBER` | `20` | |
| `METRICS_LISTEN` | – | address of the internal metrics listener, e.g. `127.0.0.1:9090`; disabled when empty, see [Operational metrics](#operational-metrics) |
| `TRUST_PROXY` | `false` | take the client IP (for rate limits) from `X-Forwarded-For` |
| `FIRMWARE_MANIFEST_URL` | – | https template with `{branch}`, e.g. `https://firmware.example.org/{branch}/sysupgrade/{branch}.manifest`; firmware notices are off when empty |
| `FIRMWARE_BRANCHES`, `FIRMWARE_DEFAULT_BRANCH` | `stable`, first branch | autoupdater branches to fetch; the default applies to nodes that report no branch (autoupdater off) |
| `FIRMWARE_REFRESH`, `FIRMWARE_OUTDATED_AFTER` | `1h`, `0` (off) | manifest fetch interval; age after which nodes with the autoupdater on are notified as well, e.g. `336h` |
| `FIRMWARE_HELP_URL` | – | link to update instructions in the messages |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TLS` | port `587`, `starttls` | email channel, enabled when `SMTP_HOST` is set; `SMTP_TLS` is `starttls`, `tls` or `none` |
| `TELEGRAM_TOKEN` | – | Telegram channel (bot token from @BotFather) |
| `MATRIX_HOMESERVER`, `MATRIX_TOKEN` | – | Matrix channel (access token of a bot account) |
| `WEBHOOKS`, `WEBHOOK_ALLOW_HTTP` | `true`, `false` | webhook channel; HTTPS only by default |
| `NTFY` | `true` | ntfy channel; shares the webhook network guard and `WEBHOOK_ALLOW_HTTP` |

Run a single instance; the state lives in one SQLite file. See [`compose.example.yaml`](compose.example.yaml) for a deployment behind a TLS reverse proxy.

## Webhooks

node-alert sends a `POST` with a JSON body:

```json
{"event": "offline", "subject": "…", "text": "…",
 "node": {"id": "…", "hostname": "…", "domain": "…", "last_seen": "…"},
 "since": "…", "action_url": "…", "timestamp": "…"}
```

`event` is `verify`, `offline`, `online`, `update` or `test`. `update` carries `"update": {"current": "…", "available": "…", "branch": "…"}`. Each request carries `X-Node-Alert-Timestamp` (unix seconds) and `X-Node-Alert-Signature: sha256=<hex>`, an HMAC-SHA256 over `timestamp + "." + body` with the secret shown on the manage page. Only publicly routable addresses are allowed: private, loopback and similar ranges are blocked at connect time, and redirects are not followed.

Discord webhook URLs (`https://discord.com/api/webhooks/<id>/<token>`, also `discordapp.com`, `ptb.` and `canary.`) work directly: for these hosts node-alert sends Discord's format (`content` with subject and text, mentions disabled) instead of the signed JSON.

## ntfy

The address is a topic URL such as `https://ntfy.sh/<topic>` or one on a self-hosted server: HTTPS, exactly one path segment of `A-Z a-z 0-9 _ -` (up to 64 characters), no query. node-alert POSTs the text as plain body with `Title`, `Click` (manage or confirm page) and `Tags` headers. There is no token support: the topic name is the secret, so pick a long random one. The same network guard as for webhooks applies.

WebPush is not planned for now; it needs JavaScript and a service worker, which the strict CSP excludes.

## Prometheus

Subscribers can scrape the metrics of their own nodes into their Prometheus. Create a token on the manage page (shown once, a new one replaces the old one, revocable); only a hash is stored.

`GET /metrics` with `Authorization: Bearer <token>` (no query parameter). Failures return `401` with `WWW-Authenticate: Bearer`; 10 failed attempts per client in 10 minutes, or more than 30 scrapes per minute per subscriber, return `429`. `503` before the first data fetch.

Metrics, all labelled `node_id`, `hostname`, `domain`: `freifunk_node_up`, `freifunk_node_last_seen_timestamp_seconds`, and for nodes with statistics `freifunk_node_uptime_seconds`, `freifunk_node_clients{band}`, `freifunk_node_clients_total`, `freifunk_node_load1`, `freifunk_node_memory_usage_ratio`, `freifunk_node_rootfs_usage_ratio`, `freifunk_node_info`, plus `freifunk_node_link_throughput{peer_id,peer_hostname,type}` per link. With firmware notices enabled, `freifunk_node_update_available` (0/1, omitted when unknown) is added. `freifunk_node_data_timestamp_seconds` is the generation time of the map data. A subscribed node missing from the data reports `up 0`.

```yaml
scrape_configs:
  - job_name: freifunk-nodes
    scheme: https
    metrics_path: /metrics
    scrape_interval: 60s
    authorization:
      credentials_file: /etc/prometheus/freifunk-nodes.token
    static_configs:
      - targets: ["alert.example.org"]
```

## Operational metrics

With `METRICS_LISTEN` set, a second listener serves Prometheus metrics (`node_alert_*`) at `GET /metrics`: deliveries by channel, event kind and result, cycle results and timestamps, node state counts, mass-outage and warm-up flags, firmware manifest fetches (`node_alert_firmware_*`), store counts and process basics. Labels never contain addresses, tokens or node names. Do not expose this listener publicly; bind it to localhost or an internal network only.

## Privacy and security

Stored data: the channel address (email address, Telegram chat ID, Matrix ID, webhook or ntfy topic URL), the chosen node IDs, the firmware-notice opt-in with the last announced version per node, and timestamps. Unsubscribing deletes all of it (SQLite `secure_delete`). Logs contain no addresses or tokens.

- Addresses, Matrix rooms, webhook secrets and manage tokens are encrypted with AES-256-GCM using a key derived from `DATA_KEY`. Lookups use HMAC-SHA256 blind indexes, and confirmation tokens are stored only as HMACs. A copied database file alone reveals neither addresses nor working links.
- Files are created with mode 0600. The container runs as non-root on a read-only root filesystem.
- Tokens appear in URLs, so pages set `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and `noindex`. Confirming and unsubscribing require a POST, so link scanners cannot trigger them.
- Reverse-proxy access logs contain the token URLs (`/manage/…`, `/confirm/…`, `/unsubscribe/…`); do not log request paths (or strip them). A manage link can be replaced on the manage page, which invalidates all older links.
- A subscriber's node IDs are stored in plaintext. They are public data, but in a stolen database copy they can be linked to a pseudonymous subscriber.
- Webhook targets are restricted to public addresses (checked at connect time), and there are per-IP and per-address rate limits.

## Development

```sh
go test -race ./...
golangci-lint run
```
