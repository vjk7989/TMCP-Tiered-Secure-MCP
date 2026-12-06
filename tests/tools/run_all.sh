#!/usr/bin/env bash
# Run every tests/tools/test_*.sh in sequence; exit non-zero if any fails.
cd "$(dirname "$0")" || exit 1
rc=0
for t in test_run_sh.sh test_env_paper.sh test_svg2pdf.sh; do
  echo "### $t"
  bash "$t" || rc=1
done
if [ $rc -eq 0 ]; then echo "ALL PASS"; else echo "SOME FAILED"; fi
exit $rc
