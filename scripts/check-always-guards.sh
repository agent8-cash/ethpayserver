#!/usr/bin/env bash
# EVERY step in the `lint:` job that does work must carry `if: always()`.
#
# The lint job's checks are independent by design (see the comment at the top
# of that job in ci.yml): each reads only the checkout, and the job fails as a
# whole if any of them fails. That only holds if nothing in it can be skipped
# by an earlier failure. When an installer keeps the default `if: success()`
# while the self-test that needs it is `if: always()`, any earlier failure
# skips the installer and the self-test then reports a missing-tool FAIL that
# masks the real failure - exactly how a PR's own red Lint once read as a
# fleet outage (`Install cosign` with no `if:` feeding `Cosign sign guard
# self-test`). Absence of `if:` and a wrong condition are the same defect.
#
# SCOPE IS `lint:` ONLY. Other jobs (e2e, build, ...) are legitimate hard
# dependency chains - you cannot run E2E tests if the server never started -
# and e2e-postmerge-testnet uses `if: failure()`, which this does not model.
#
# EXEMPT: unnamed `uses:`-only setup steps (checkout, toolchain, cache). The
# job's own comment keeps them on the default deliberately: with a broken
# checkout or toolchain there is nothing meaningful to run. A `uses:` step
# that carries a `name:` (e.g. `Install cosign`) is an installer some later
# step depends on, so it IS checked.
#
#   rc 0  every checked step in lint: is if: always()
#   rc 1  at least one is not (named, with its line number)
#   rc 2  COULD NOT RUN - workflow absent, unparseable, or has no lint: job.
#         Never a pass: a guard that reports clean over a set it could not
#         read is the failure mode this whole family exists to avoid.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${1:-$(cd "$HERE/.." && pwd)}"
WF="$ROOT/.github/workflows/ci.yml"

[ -f "$WF" ] || { echo "FAILED: no $WF - the check COULD NOT RUN (not a pass)"; exit 2; }

python3 -c 'import yaml' 2>/dev/null || {
    echo "FAILED: python3 here has no yaml module, so $WF cannot be parsed."
    echo "        This is a MISSING DEPENDENCY, not a finding about the workflow."
    echo "        Install python3-yaml (PyYAML). COULD NOT RUN (not a pass)."
    exit 2
}

# Composed, not loaded: the node tree keeps line numbers, so an offender is
# reported where a human can find it.
python3 - "$WF" <<'PY'
import sys, yaml
path = sys.argv[1]
def could_not(msg):
    print(f"FAILED: {msg} - the check COULD NOT RUN (not a pass)"); sys.exit(2)
try:
    root = yaml.compose(open(path).read())
except Exception as e:
    could_not("cannot parse " + path + ": " + " ".join(str(e).split()))
def get(node, key):
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == key:
                return v
    return None
lint = get(get(root, "jobs"), "lint")
steps = get(lint, "steps")
if not isinstance(steps, yaml.SequenceNode) or not steps.value:
    could_not(f"no lint: job with steps in {path}")
checked = bad = 0
for step in steps.value:
    line = step.start_mark.line + 1
    name, cond = get(step, "name"), get(step, "if")
    name = name.value if isinstance(name, yaml.ScalarNode) else None
    cond = cond.value.strip() if isinstance(cond, yaml.ScalarNode) else None
    if name is None and get(step, "run") is None and get(step, "uses") is not None:
        continue  # setup prologue: unnamed uses:-only step
    checked += 1
    label = name or "(unnamed run: step)"
    if cond not in ("always()", "${{ always() }}"):
        print(f"FAILED  ci.yml:{line} lint step '{label}' has if: {cond or '(none, i.e. success())'} - an earlier failure skips it, and whatever depends on it then fails for the wrong reason")
        bad += 1
if checked == 0:
    could_not("lint: has no checkable steps - reporting clean here would be reporting on nothing")
if bad:
    print(f"FAIL: {bad} of {checked} lint step(s) are not if: always()."); sys.exit(1)
print(f"OK: all {checked} lint step(s) are if: always().")
PY
