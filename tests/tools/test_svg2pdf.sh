#!/usr/bin/env bash
# S4: scripts/svg2pdf.py. Edge calls run one at a time (shared profile).
. "$(dirname "$0")/lib.sh"
S2P="$TMCP/scripts/svg2pdf.py"
D="$TT/svg2pdf"
rm -rf "$D"; mkdir -p "$D" "$D/dir with spaces"

conv() { python -I "$S2P" "$@"; }

# pdf_ok <name> <pdf> <want_w_pt> <want_h_pt>: %PDF, /Count 1, MediaBox within 1pt (1px = 0.75pt).
pdf_ok() {
  local n=$1 p=$2
  if [ ! -s "$p" ]; then bad "$n.exists" "$p missing"; return; fi
  [ "$(head -c4 "$p")" = "%PDF" ] && ok "$n.magic" || bad "$n.magic" "not %PDF"
  local c; c=$(grep -a -oE '/Count [0-9]+' "$p" | sort -u | tr '\n' ' ')
  [ "$c" = "/Count 1 " ] && ok "$n.one_page" || bad "$n.one_page" "got '$c'"
  local mb; mb=$(grep -a -oE '/MediaBox ?\[[^]]*\]' "$p" | head -1 | sed 's/.*\[//; s/\].*//')
  if awk -v m="$mb" -v w="$3" -v h="$4" 'BEGIN{n=split(m,a," "); if(n!=4) exit 1;
      dw=a[3]-a[1]-w; dh=a[4]-a[2]-h; exit !(dw<=1 && dw>=-1 && dh<=1 && dh>=-1)}'; then
    ok "$n.size"; else bad "$n.size" "MediaBox '$mb', want ${3}x${4}pt"; fi
}

# AC: width/height attrs -> 1-page PDF next to source. 200x100px = 150x75pt
cp "$TMCP/paper/figures/test.svg" "$D/plain.svg"
out=$(conv "$D/plain.svg"); expect_rc plain.rc 0 $?
pdf_ok plain "$D/plain.pdf" 150 75
case "$out" in G:*) ok plain.out_on_G ;; *) bad plain.out_on_G "printed '$out'" ;; esac

# viewBox only: 300x150 -> 225x112.5pt
cat >"$D/vb.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 150"><rect width="300" height="150" fill="#ccc"/></svg>
SVG
conv "$D/vb.svg" >/dev/null; expect_rc viewbox_only.rc 0 $?
pdf_ok viewbox_only "$D/vb.pdf" 225 112.5

# viewBox with negative origin and commas: 100x50 -> 75x37.5pt
cat >"$D/vbneg.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="-10,-10,100,50"><circle r="5"/></svg>
SVG
conv "$D/vbneg.svg" >/dev/null; expect_rc viewbox_neg.rc 0 $?
pdf_ok viewbox_neg "$D/vbneg.pdf" 75 37.5

# explicit px units, XML prolog, multi-line <svg> tag: 100x50px -> 75x37.5pt
cat >"$D/px.svg" <<'SVG'
<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg"
     width="100px" height="50px">
  <rect width="100" height="50" fill="#eee"/>
</svg>
SVG
conv "$D/px.svg" >/dev/null; expect_rc px_units.rc 0 $?
pdf_ok px_units "$D/px.pdf" 75 37.5

# inch units, no viewBox: correct size (144x72pt) or a clear failure
cat >"$D/in.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="2in" height="1in"><rect width="10" height="10"/></svg>
SVG
conv "$D/in.svg" >/dev/null 2>"$D/in.err"; rc=$?
if [ $rc -eq 0 ]; then pdf_ok inch_units "$D/in.pdf" 144 72
elif [ $rc -eq 1 ] && grep -q 'svg2pdf failed' "$D/in.err"; then ok inch_units.clear_failure
else bad inch_units "exit $rc"; fi

# inch units plus viewBox: must not silently take the viewBox numbers as px
cat >"$D/inv.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="2in" height="1in" viewBox="0 0 50 50"><rect width="10" height="10"/></svg>
SVG
conv "$D/inv.svg" >/dev/null 2>"$D/inv.err"; rc=$?
if [ $rc -eq 0 ]; then pdf_ok inch_with_viewbox "$D/inv.pdf" 144 72
elif [ $rc -eq 1 ] && grep -q 'svg2pdf failed' "$D/inv.err"; then ok inch_with_viewbox.clear_failure
else bad inch_with_viewbox "exit $rc"; fi

# error paths -> exit 1, no PDF
conv >/dev/null 2>&1; expect_rc no_arg 1 $?
conv "$D/plain.svg" "$D/vb.svg" >/dev/null 2>&1; expect_rc two_args 1 $?
conv "$D/missing.svg" >/dev/null 2>&1; expect_rc missing_file 1 $?
[ ! -e "$D/missing.pdf" ] && ok missing_file.no_pdf || bad missing_file.no_pdf
echo "hello, not an svg" >"$D/text.svg"
conv "$D/text.svg" >/dev/null 2>&1; expect_rc non_svg_text 1 $?
[ ! -e "$D/text.pdf" ] && ok non_svg_text.no_pdf || bad non_svg_text.no_pdf
printf '\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR' >"$D/img.png"
conv "$D/img.png" >/dev/null 2>&1; expect_rc non_svg_binary 1 $?
: >"$D/empty.svg"
conv "$D/empty.svg" >/dev/null 2>&1; expect_rc empty_file 1 $?
cat >"$D/nosize.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>
SVG
conv "$D/nosize.svg" >/dev/null 2>"$D/nosize.err"; expect_rc no_size 1 $?
grep -q 'svg2pdf failed' "$D/nosize.err" && ok no_size.message || bad no_size.message
conv "$D" >/dev/null 2>&1; expect_rc dir_arg 1 $?

# stale output is replaced
cp "$D/plain.svg" "$D/stale.svg"; echo junk >"$D/stale.pdf"
conv "$D/stale.svg" >/dev/null; expect_rc stale.rc 0 $?
pdf_ok stale "$D/stale.pdf" 150 75

# Windows paths: spaces, backslashes
cp "$D/plain.svg" "$D/dir with spaces/my fig.svg"
conv "$D/dir with spaces/my fig.svg" >/dev/null; expect_rc spaces.rc 0 $?
pdf_ok spaces "$D/dir with spaces/my fig.pdf" 150 75
cp "$D/plain.svg" "$D/bs.svg"
conv 'G:\pavii-ade\.cache\tmp\tooltests\svg2pdf\bs.svg' >/dev/null; expect_rc backslash.rc 0 $?
pdf_ok backslash "$D/bs.pdf" 150 75

# nothing written outside G: by Edge into %TEMP% during one conversion (name-filtered)
mark="$D/.mark"; : >"$mark"; sleep 1
cp "$D/plain.svg" "$D/tempcheck.svg"
conv "$D/tempcheck.svg" >/dev/null
tmpd=$(cygpath -u "${TEMP:-$LOCALAPPDATA/Temp}" 2>/dev/null)
leak=$(find "$tmpd" -maxdepth 1 -newer "$mark" \( -iname '*scoped_dir*' -o -iname '*edge*' \
  -o -iname '*chrome*' -o -iname '*.pdf' -o -iname 'wrap.html' \) 2>/dev/null)
[ -z "$leak" ] && ok no_temp_writes_outside_G || bad no_temp_writes_outside_G "$leak"

finish
