#!/usr/bin/env python3
"""Rebuild rules/falco_base_rules.yaml from Falco's default rules.

Keeps every list and macro, and drops the rules Anton does not need.
Usage: python3 import_falco_rules.py [path/to/falco_rules.yaml]
"""
import pathlib
import re
import sys

DROPPED = {
    "Directory traversal monitored file read": "aimed at web apps that serve files",
    "System user interactive": "noisy and low value here",
    "Contact K8S API Server From Container": "Anton does not use Kubernetes",
    "Debugfs Launched in Privileged Container": "Anton runs no privileged containers",
    "PTRACE anti-debug attempt": "noisy; the PTRACE attach rule is kept",
    "Find AWS Credentials": "Anton uses no cloud credentials",
    "Disallowed SSH Connection Non Standard Port": "needs a per-site list of SSH ports",
}

source = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/falco/falco_rules.yaml")
target = pathlib.Path(__file__).resolve().parent.parent / "rules" / "falco_base_rules.yaml"

# A block is one top-level YAML item plus everything up to the next one.
blocks = re.split(r"(?m)^(?=- )", source.read_text())
kept, dropped, rules_kept = [], set(), 0
for block in blocks:
    match = re.match(r"- rule: (.+)", block)
    if match:
        name = match.group(1).strip()
        if name in DROPPED:
            dropped.add(name)
            continue
        rules_kept += 1
    kept.append(block)

missing = set(DROPPED) - dropped
if missing:
    sys.exit(f"Not found in {source}, check DROPPED: {sorted(missing)}")

notice = [
    "# MODIFIED by Anton Watch from the Falco default rules.",
    "# Do not edit by hand: run scripts/import_falco_rules.py.",
    "# Rules removed:",
    *[f"#   - {name}: {why}" for name, why in DROPPED.items()],
    "#",
    "",
]
target.write_text("\n".join(notice) + "".join(kept))
print(f"Kept {rules_kept} Falco rules, dropped {len(dropped)}. Wrote {target.name}")
