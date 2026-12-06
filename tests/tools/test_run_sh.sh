#!/usr/bin/env bash
# S3: proofs/run.sh exit-code contract.
. "$(dirname "$0")/lib.sh"
RUN="$TMCP/proofs/run.sh"
D="$TT/run_sh"
rm -rf "$D"; mkdir -p "$D" "$D/dir with spaces"

# run <name> <want_rc> [file]
run() { local n=$1 want=$2; shift 2; bash "$RUN" "$@" >"$D/$n.out" 2>&1; expect_rc "$n" "$want" $?; }

# AC: one true query -> 0
run smoke_true 0 "$TMCP/proofs/smoke.pv"

# empty / null input
run no_arg 1
run empty_arg 1 ""
run missing_file 1 "$D/nope.pv"
run dir_arg 1 "$D"

# AC: all queries true (2 statements) -> 0
cat >"$D/two_true.pv" <<'PV'
free c: channel.
free s: bitstring [private].
free t: bitstring [private].
query attacker(s).
query attacker(t).
process 0
PV
run two_true 0 "$D/two_true.pv"

# AC: one false among two -> 1
cat >"$D/one_false.pv" <<'PV'
free c: channel.
free s: bitstring [private].
free t: bitstring [private].
query attacker(s).
query attacker(t).
process out(c, t)
PV
run one_false 1 "$D/one_false.pv"
grep -q 'is false' "$D/one_false.out" && ok one_false_shown || bad one_false_shown "RESULT line not echoed"

# AC: "cannot be proved" -> 1
cat >"$D/cannot.pv" <<'PV'
set reconstructTrace = false.
free c: channel.
free s: bitstring [private].
query attacker(s).
process out(c, s)
PV
run cannot_be_proved 1 "$D/cannot.pv"
grep -q 'cannot be proved' "$D/cannot_be_proved.out" && ok cannot_be_proved_shown || bad cannot_be_proved_shown "RESULT line not echoed"

# boundary: 0 queries -> not "all queries true" -> 1
cat >"$D/zero.pv" <<'PV'
free c: channel.
process 0
PV
run zero_queries 1 "$D/zero.pv"

# empty file -> 1
: >"$D/empty.pv"
run empty_file 1 "$D/empty.pv"

# error path: ProVerif syntax error must not exit 0
cat >"$D/syntax.pv" <<'PV'
free c: channel.
free s: bitstring [private].
query attacker(s
process 0
PV
run syntax_error 1 "$D/syntax.pv"

# multi-line query: one statement, two goals, both true -> 0 (all queries true)
cat >"$D/multi.pv" <<'PV'
free c: channel.
free s: bitstring [private].
free t: bitstring [private].
query attacker(s);
      attacker(t).
process 0
PV
run multiline_query_all_true 0 "$D/multi.pv"

# multi-line query with one false goal -> 1
cat >"$D/multi_false.pv" <<'PV'
free c: channel.
free s: bitstring [private].
free t: bitstring [private].
query attacker(s);
      attacker(t).
process out(c, t)
PV
run multiline_query_one_false 1 "$D/multi_false.pv"

# a query line inside a comment is not a query: one real true query -> 0
cat >"$D/commented.pv" <<'PV'
free c: channel.
free s: bitstring [private].
(*
query attacker(c).
*)
query attacker(s).
process 0
PV
run commented_query 0 "$D/commented.pv"

# Windows paths: spaces and backslashes
cp "$TMCP/proofs/smoke.pv" "$D/dir with spaces/smoke.pv"
run path_with_spaces 0 "$D/dir with spaces/smoke.pv"
run windows_backslash_path 0 'G:\pavii-ade\research\tmcp\proofs\smoke.pv'

finish
