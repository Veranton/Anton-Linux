# Anton Watch

A custom Falco setup for Anton Linux. It watches for suspicious activity, rates each alert and writes a report. It never patches or changes anything.

## What is ours and what is Falco's

| Part | Source |
| --- | --- |
| Detection engine | Falco, unmodified |
| `rules/falco_base_rules.yaml` (18 rules) | Adapted from Falco's default rules |
| `rules/anton_rules.yaml` (10 rules) | Ours |
| `src/main.rs`, the alert rater | Ours |

## What Anton's rules watch

| Where | Alerts on |
| --- | --- |
| Either container | A shell being opened |
| Scanner | Unknown programs, any network connection, changes to scan history |
| Dashboard | Unknown programs, outgoing network connections, anything but the web server reading the private key or password file |
| Anywhere | Changes to Anton's programs or Falco's configuration, crypto miners |

`anton_rules.yaml` also tells two low-rated Falco rules to skip Anton containers. Falco reports only the first rule that matches, so they would otherwise hide Anton's shell alert.

The shell rule allows the health checks in `compose.yaml` by their exact text. If you change one, update `anton_expected_shell` to match.

## Run it locally

Needs Falco, Rust and, for the container tests, the `anton-linux-scanner:local` and `anton-linux-dashboard:local` images.

```bash
bash run-local.sh --test
```

This runs for 60 seconds, sets off seven harmless tests and writes `report.md`. It asks for your sudo password because Falco needs root. Without `--test` it runs until Ctrl+C.

## Ratings

| Falco priority | Rating | What to do |
| --- | --- | --- |
| Critical, Error and above | High | Review now; a person approves any patch |
| Warning | Medium | Tell the team |
| Notice and below | Low | Include in the summary |

Alerts from Anton's own containers move up one level.

## Update Falco's rules

After upgrading Falco:

```bash
python3 scripts/import_falco_rules.py
```

## Not done yet

- Sending messages for medium alerts
- Showing alerts in the Anton dashboard
- Forwarding to Wazuh

See `NOTICE` for attribution.
