# Anton Watch

A custom Falco setup for Anton Linux. It watches for suspicious activity, rates each alert and writes a report. It never patches or changes anything.

## What is ours and what is Falco's

| Part | Source |
| --- | --- |
| Detection engine | Falco, unmodified |
| `rules/falco_base_rules.yaml` (18 rules) | Adapted from Falco's default rules |
| `rules/anton_rules.yaml` (7 rules) | Ours |
| `src/main.rs`, the alert rater | Ours |

## Run it locally

Needs Falco, Rust and, for the container test, the `anton-linux-scanner:local` image.

```bash
bash run-local.sh --test
```

This runs for 45 seconds, sets off four harmless test alerts and writes `report.md`. It asks for your sudo password because Falco needs root. Without `--test` it runs until Ctrl+C.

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
