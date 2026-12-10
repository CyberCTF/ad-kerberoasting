#!/usr/bin/env python3
"""Print the lab's inputs as NAME=value lines for CI's environment ($GITHUB_ENV).

Isoloom 3.0 delivers every input of the spec (`isoloom inspect inputs`) as a Compose secret that
must be set. CI runs the lab as a player without a launch token would: an objective's flag input
(CTF_FLAG_<KEY>) takes the objective's development value (`dev` in .ctf/objectives.json), and any
other input a fixed placeholder.

  isoloom inspect inputs | dev_inputs.py >> "$GITHUB_ENV"         # CI
  set -a; . <(isoloom inspect inputs | dev_inputs.py --shell); set +a  # a shell, quoted
"""
import json
import re
import shlex
import sys

shell = sys.argv[1:] == ["--shell"]
names = json.load(sys.stdin)
dev = {}
try:
    with open(".ctf/objectives.json", encoding="utf-8") as f:
        raw = json.load(f)
    for o in raw["objectives"] if isinstance(raw, dict) else raw:
        for x in [o, *o.get("steps", [])]:
            if isinstance(x.get("dev"), str):
                dev["CTF_FLAG_" + re.sub(r"[^A-Z0-9]", "_", x["key"].upper())] = x["dev"]
except FileNotFoundError:
    pass
for name in names:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        sys.exit(f"input name {name!r} isn't an environment variable name")
    value = dev.get(name, f"dev-{name.lower()}")
    if "\n" in value:
        sys.exit(f"{name}: a development value must be one line")
    print(f"{name}={shlex.quote(value) if shell else value}")
