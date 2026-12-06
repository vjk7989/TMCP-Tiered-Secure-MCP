# Shared helpers for tests/tools/test_*.sh. Sourced, not run.
TMCP=G:/pavii-ade/research/tmcp
TT=G:/pavii-ade/.cache/tmp/tooltests
mkdir -p "$TT"
PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $1${2:+: $2}"; }
# expect_rc <name> <want_rc> <got_rc>
expect_rc() { if [ "$3" -eq "$2" ]; then ok "$1"; else bad "$1" "exit $3, want $2"; fi; }
finish() { echo "== $(basename "$0"): $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]; }
