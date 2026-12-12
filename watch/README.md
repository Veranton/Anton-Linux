# Anton Watch

Falco rules and an alert rater for Anton Linux. It watches for suspicious activity, rates each alert and writes a report. It never patches or changes what it watches.

## Parts

| Part | Source |
| --- | --- |
| Detection engine and default rules | Falco, unmodified, from its own package |
| `rules/anton_rules.yaml` (10 rules) | Ours, loaded after the default rules |
| `falco/anton-watch.yaml` | Our Falco settings drop-in |
| `src/main.rs`, the alert rater | Ours |

Falco's own default rules are used as its package installs them, in `/etc/falco/falco_rules.yaml`. None are copied, changed or removed.

## What Anton's rules watch

| Where | Alerts on |
| --- | --- |
| Either container | A shell being opened, except the exact health checks and entrypoint |
| Scanner | Unknown programs, any network use, changes to scan history |
| Dashboard | Unknown programs, IP listeners other than nginx, outbound traffic outside the HTTPS health check, and programs other than nginx opening credentials |
| Anywhere | Changes to Anton's programs or Falco's configuration, crypto miners |

The rules check executable paths and match the shell commands for the Compose health checks exactly. If a health check changes, update the matching command in `rules/anton_rules.yaml` and run the alert test.

## Install into the Falco service

Use a Linux host with Falco 0.45.2, its default rules and container metadata plugin, and a kernel that supports modern eBPF. The installer needs `jq`, Docker Compose v2, and permission to write to Falco's configuration directories. Falco must be able to read metadata from the Docker daemon that runs Anton.

Run these commands from the repository root. If you configure image overrides in the shell, export them before invoking the installer. Compose also reads image settings from the project's `.env`.

```bash
sudo --preserve-env=ANTON_SCANNER_IMAGE,ANTON_DASHBOARD_IMAGE bash watch/install-falco-rules.sh
sudo systemctl restart falco-modern-bpf.service
```

The installer resolves the image repositories from Compose, validates the rendered rules with Falco's defaults, and installs them in `/etc/falco/rules.d/` alongside a settings drop-in in `/etc/falco/config.d/`. Rerun the installer and restart the service whenever the configured repositories change. The service emits every matching rule as JSON and appends alerts to `/var/log/falco_events.json`. Configure log rotation for that file if you keep this output enabled.

## Test live alerts and reporting

```bash
bash watch/run-local.sh --test
```

The test needs the foreground prerequisites below, access to Docker, and the Linux `script` utility. It uses unique registry-qualified fixture image tags on the local daemon and removes its fixtures on exit. Each assertion reads events from the same foreground Falco stream that feeds the report. The test also checks that `watch/report-test.md` contains a promoted scanner alert and a dashboard credential alert with its file path. `bash watch/test-alerts.sh` runs the same test.

## Run the rater

```bash
bash watch/run-local.sh
```

The launcher needs the pinned Rust toolchain, Docker Compose v2, `jq`, Falco with its upstream rules and container plugin, and sudo access for Falco. It reads the repositories from Compose and runs Falco in the foreground until Ctrl+C. The report goes to `watch/report.md` and Falco diagnostics go to `watch/falco.log`. Test mode uses separate report and log paths and bounds the capture to 120 seconds.

## Ratings

| Falco priority | Rating | What to do |
| --- | --- | --- |
| Critical, Error and above | High | Review now; a person approves any patch |
| Warning | Medium | Tell the team |
| Notice and below | Low | Include in the summary |

Alerts from the configured scanner and dashboard repositories move up one level. Tags and digests do not affect matching. When piping JSON into the rater directly, set `ANTON_SCANNER_REPOSITORY` and `ANTON_DASHBOARD_REPOSITORY` to the repository names without tags or digests. The report keeps the affected file, rename paths, or network endpoint when supplied by Falco. See the [redacted sample report](sample-report.md).

## Not done yet

- Sending messages for medium alerts
- Showing alerts in the Anton dashboard
