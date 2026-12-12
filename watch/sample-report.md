# Anton Watch sample report

This example uses redacted deployment details and illustrative events.

3 alerts: 2 high, 1 medium, 0 low

## HIGH (2)

Review now. A person approves any patch.

| Time (UTC) | Rule | Where | Target | Command |
|---|---|---|---|---|
| 2026-01-01T10:00:00Z | Anton - Dashboard secret read by another program | `registry.example/anton/dashboard` | `/run/anton-tls/htpasswd` | `[redacted]` |
| 2026-01-01T10:01:00Z | Anton - Unexpected program in scanner | `registry.example/anton/scanner` | `-` | `[redacted]` |

## MEDIUM (1)

Tell the team.

| Time (UTC) | Rule | Where | Target | Command |
|---|---|---|---|---|
| 2026-01-01T10:02:00Z | Terminal shell in container | `registry.example/anton/scanner` | `-` | `[redacted]` |
