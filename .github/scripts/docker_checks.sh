#!/usr/bin/env bash
# Runs the lab's Docker edition as Isoloom 3.0 documents it (the comment atop the generated
# compose.yml): up and ready, then every check runner the spec places (`isoloom inspect
# checks.positions`) and every machine's exec checks, each printing a PASS or FAIL line per check.
# Fails when one check does. Needs the lab's inputs in the environment (dev_inputs.py) and
# `isoloom generate --target docker` done. `down` is the workflow's own step.
set -uo pipefail
compose=(docker compose -f .isoloom/docker/compose.yml)
"${compose[@]}" up -d --build --wait || exit 1
failed=0
for runner in $(isoloom inspect checks.positions | python3 -Ic 'import json,sys; print(" ".join(p["runner"] for p in json.load(sys.stdin) if p.get("runner")))'); do
  echo "== $runner"
  "${compose[@]}" --profile check run --rm "$runner" || failed=1
done
shopt -s nullglob
for script in .isoloom/docker/checks/isoloom-exec-*.sh; do
  machine=$(basename "$script" .sh); machine=${machine#isoloom-exec-}
  echo "== exec checks in $machine"
  "${compose[@]}" exec -T "$machine" sh -s < "$script" || failed=1
done
exit $failed
