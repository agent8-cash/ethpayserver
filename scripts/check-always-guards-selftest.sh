#!/usr/bin/env bash
# Proves check-always-guards.sh FIRES. A guard only ever observed to pass is
# indistinguishable from one that cannot fail.
set -uo pipefail
GUARD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-always-guards.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0

# Every case below needs PyYAML to reach a verdict; without it they would test
# the image, not the guard. Exit 77 is the suite's skip.
python3 -c 'import yaml' 2>/dev/null || {
    echo "SKIPPED every case: python3 here has no yaml module. Nothing was checked. Install python3-yaml (PyYAML)."
    exit 77
}

mkwf() { mkdir -p "$TMP/$1/.github/workflows"; cat > "$TMP/$1/.github/workflows/ci.yml"; }

check() { # desc expected_rc root [stdout_must_contain]
  local desc="$1" want="$2" root="$3" needle="${4:-}" out rc
  out=$(bash "$GUARD" "$root" 2>&1); rc=$?
  if [ "$rc" = "$want" ] && { [ -z "$needle" ] || grep -qF -- "$needle" <<<"$out"; }; then
    echo "ok: $desc (rc $rc)"; pass=$((pass+1))
  else
    echo "FAIL: $desc - wanted rc $want${needle:+ and '$needle'}, got $rc"; sed 's/^/    /' <<<"$out"; fail=$((fail+1))
  fi
}

mkwf clean <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Install a tool
        if: always()
        run: echo install
      - name: Self-test
        if: ${{ always() }}
        run: echo test
EOS
check "every lint step always() passes" 0 "$TMP/clean" "OK:"

mkwf missing <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Check one
        if: always()
        run: echo one
      - name: Install a tool
        run: echo install
      - name: Self-test
        if: always()
        run: echo test
EOS
check "a run: step with no if: FIRES, named with its line" 1 "$TMP/missing" "ci.yml:8 lint step 'Install a tool'"

mkwf success <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Install a tool
        if: success()
        run: echo install
EOS
check "if: success() FIRES - a wrong condition is the same defect" 1 "$TMP/success" "Install a tool"

mkwf other <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Install a tool
        if: github.event_name == 'push'
        run: echo install
EOS
check "any non-always() condition FIRES" 1 "$TMP/other" "Install a tool"

# The real cosign shape: a NAMED uses: installer is a dependency, so it is checked.
mkwf nameduses <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Install cosign
        uses: sigstore/cosign-installer@v4
      - name: Cosign self-test
        if: always()
        run: echo test
EOS
check "a named uses: installer with no if: FIRES - the cosign bug" 1 "$TMP/nameduses" "Install cosign"

mkwf prologue <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Check one
        if: always()
        run: echo one
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - name: Clippy
        if: always()
        run: echo clippy
EOS
check "unnamed uses:-only setup steps with no if: pass" 0 "$TMP/prologue" "OK:"

mkwf otherjobs <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - name: Check one
        if: always()
        run: echo one
  e2e:
    runs-on: ubuntu-24.04
    steps:
      - name: Start server
        run: echo start
      - name: Upload on failure
        if: failure()
        run: echo upload
  build:
    runs-on: ubuntu-24.04
    steps:
      - name: Build
        run: cargo build
EOS
check "non-always() steps in other jobs are NOT checked" 0 "$TMP/otherjobs" "OK:"

mkdir -p "$TMP/absent"
check "an absent workflow is COULD NOT RUN" 2 "$TMP/absent" "COULD NOT RUN (not a pass)"

mkwf nolint <<'EOS'
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - run: cargo build
EOS
check "a workflow with no lint: job is COULD NOT RUN" 2 "$TMP/nolint" "COULD NOT RUN (not a pass)"

mkwf onlyprologue <<'EOS'
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
EOS
check "a lint: job with nothing to check is COULD NOT RUN, not clean" 2 "$TMP/onlyprologue" "COULD NOT RUN (not a pass)"

mkwf unparseable <<'EOS'
jobs:
  lint:
    runs-on: [ubuntu-24.04
EOS
check "an unparseable workflow is COULD NOT RUN" 2 "$TMP/unparseable" "COULD NOT RUN (not a pass)"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
