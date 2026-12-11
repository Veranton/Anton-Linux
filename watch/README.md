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
| Dashboard | Unknown programs, network use other than to itself, anything but nginx reading the private key or password file |
| Anywhere | Changes to Anton's programs or Falco's configuration, crypto miners |

Programs are trusted by their path, not their name. The shell rule allows the health checks in `compose.yaml` by their exact text. If you change one, update `anton_expected_shell` to match; `test-alerts.sh` fails until you do.

## Install into the Falco service

```bash
sudo bash install-falco-rules.sh
sudo systemctl restart falco-modern-bpf.service
```

This copies the drop-in to `/etc/falco/config.d/` and the rules to `/etc/falco/rules.d/`, then validates them. The settings make every matching rule fire, print JSON, and append alerts to `/var/log/falco_events.json`. Nothing rotates that file.

## Test the installed rules

```bash
bash test-alerts.sh
```

Needs Docker, `jq` and permission to read the journal. It makes throwaway copies of `alpine:3` under the Anton image names, triggers the rules inside short-lived containers and prints PASS or FAIL for each check. It restores any existing images with those names and removes what it created.

## Run the rater

```bash
bash run-local.sh
```

Runs a second Falco in the foreground until Ctrl+C and writes `report.md`. It asks for your sudo password because Falco needs root. With `--test` it stops after 120 seconds and also runs `test-alerts.sh`, which needs the installed service.

## Ratings

| Falco priority | Rating | What to do |
| --- | --- | --- |
| Critical, Error and above | High | Review now; a person approves any patch |
| Warning | Medium | Tell the team |
| Notice and below | Low | Include in the summary |

Alerts from the `anton-linux-scanner` and `anton-linux-dashboard` images move up one level. If you change the image names in `compose.yaml`, change them in `rules/anton_rules.yaml` and `src/main.rs` too.

## Not done yet

- Sending messages for medium alerts
- Showing alerts in the Anton dashboard
