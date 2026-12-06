#!/usr/bin/env bash
# Build the arXiv source package of the NAMED paper: paper/build/tmcp-arxiv.tar.gz. Prints the page count and file list.
set -u
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/scripts/env-paper.sh"
cd "$root" || exit 1
stage=paper/build/arxiv
check=paper/build/arxiv-check
out=paper/build/tmcp-arxiv.tar.gz

# The package carries every figures/*.pdf that main.tex or a section includes. A missing or non-PDF figure fails.
figs="$(grep -ho '\\includegraphics[^{]*{[^}]*}' paper/main.tex paper/sections/*.tex | sed 's/.*{\(.*\)}/\1/' | sort -u)"
for f in $figs; do
  case "$f" in
    figures/*.pdf) [ -f "paper/$f" ] || { echo "build_arxiv: missing figure: $f" >&2; exit 1; } ;;
    *) echo "build_arxiv: unsupported figure reference: $f" >&2; exit 1 ;;
  esac
done

rm -rf "$stage" "$check" "$out"
mkdir -p "$stage/sections" "$stage/figures" "$stage/data" "$check" || exit 1

{ printf '\\def\\named{}\n'; cat paper/main.tex; } > "$stage/main.tex" || exit 1
cp paper/sections/*.tex "$stage/sections/" || exit 1
for f in $figs; do
  cp "paper/$f" "$stage/figures/" || exit 1
done
for f in attacks equivocation msg_overhead ledger; do
  cp "paper/data/$f.csv" "$stage/data/" || exit 1
done
cp paper/refs.bib "$stage/" || exit 1
cat > "$stage/00README.json" <<'EOF'
{
  "spec_version": 1,
  "process": {"compiler": "xelatex"},
  "texlive_version": 2025,
  "sources": [{"filename": "main.tex", "usage": "toplevel"}]
}
EOF

outabs="$root/$check"
(cd "$stage" && "$TEC" -X compile main.tex --keep-logs --keep-intermediates --outdir "$outabs") || exit 1
grep -aoE 'Output written on .*[0-9]+ pages?' "$check/main.log" | tail -n 1 | grep . || exit 1
cp "$check/main.bbl" "$stage/main.bbl" || exit 1

tar -czf "$out" -C "$stage" . || exit 1
tar -tzf "$out"
