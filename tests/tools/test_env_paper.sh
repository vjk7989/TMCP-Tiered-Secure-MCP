#!/usr/bin/env bash
# S2: scripts/env-paper.sh and a minimal IEEEtran build.
. "$(dirname "$0")/lib.sh"
ENVSH="$TMCP/scripts/env-paper.sh"
D="$TT/env_paper"
rm -rf "$D"; mkdir -p "$D" "$D/dir with spaces"

# sourcing under set -eu succeeds and exports both vars to child processes
out=$(bash -c "set -eu; . '$ENVSH'; bash -c 'echo \"\$TEC|\$TECTONIC_CACHE_DIR\"'"); expect_rc source_set_eu 0 $?
[ "$out" = "G:/pavii-ade/.cache/tectonic/tectonic.exe|G:/pavii-ade/.cache/tectonic/cache" ] \
  && ok exported_values || bad exported_values "got '$out'"

# sourcing twice is harmless: same full environment as sourcing once
e1=$(bash -c ". '$ENVSH'; env | grep -v '^_=' | sort")
e2=$(bash -c ". '$ENVSH'; . '$ENVSH'; env | grep -v '^_=' | sort"); expect_rc source_twice 0 $?
[ "$e1" = "$e2" ] && ok source_twice_idempotent || bad source_twice_idempotent "env differs"

. "$ENVSH"
[ -f "$TEC" ] && [ -x "$TEC" ] && ok tec_exists || bad tec_exists "$TEC"
"$TEC" --version >/dev/null 2>&1; expect_rc tec_runs 0 $?
case "$TEC" in G:/*) ok tec_under_G ;; *) bad tec_under_G "$TEC" ;; esac
case "$TECTONIC_CACHE_DIR" in G:/pavii-ade/.cache/tectonic/*) ok cache_under_G ;; *) bad cache_under_G "$TECTONIC_CACHE_DIR" ;; esac

# AC: minimal IEEEtran conference doc builds; cache non-empty; no %LOCALAPPDATA%/TectonicProject
"$TEC" -X compile "$TMCP/paper/smoke/smoke.tex" --outdir "$D" >"$D/build.log" 2>&1; expect_rc smoke_build 0 $?
[ "$(head -c4 "$D/smoke.pdf" 2>/dev/null)" = "%PDF" ] && ok smoke_pdf || bad smoke_pdf "no PDF"
[ -n "$(ls -A "$TECTONIC_CACHE_DIR" 2>/dev/null)" ] && ok cache_non_empty || bad cache_non_empty
lad=$(cygpath -u "$LOCALAPPDATA" 2>/dev/null)
[ ! -d "$lad/TectonicProject" ] && ok no_localappdata_tectonic || bad no_localappdata_tectonic "$lad/TectonicProject exists"

# Windows path with spaces
cp "$TMCP/paper/smoke/smoke.tex" "$D/dir with spaces/my doc.tex"
"$TEC" -X compile "$D/dir with spaces/my doc.tex" --outdir "$D/dir with spaces" >"$D/build2.log" 2>&1
expect_rc build_path_with_spaces 0 $?
[ "$(head -c4 "$D/dir with spaces/my doc.pdf" 2>/dev/null)" = "%PDF" ] && ok spaces_pdf || bad spaces_pdf

# error path: a broken doc fails
printf '\\documentclass[conference]{IEEEtran}\n\\begin{document}\n\\undefinedmacro\n\\end{document}\n' >"$D/bad.tex"
"$TEC" -X compile "$D/bad.tex" --outdir "$D" >"$D/build3.log" 2>&1
[ $? -ne 0 ] && ok broken_doc_fails || bad broken_doc_fails "exit 0"
[ ! -d "$lad/TectonicProject" ] && ok no_localappdata_tectonic_after_all || bad no_localappdata_tectonic_after_all

finish
