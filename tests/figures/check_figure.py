#!/usr/bin/env python3
"""Stdlib-only checker for paper figures (SVG, optional companion PDF).

Usage:
  check_figure.py <svg> --max-width 672 --max-height 288
                  [--max-accent-nodes 2] [--max-nodes 9]
                  [--require-term T ...] [--pdf <pdf>]
Exit 0 when every check passes, 1 otherwise (one line per failure on stderr).
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ET

SVG_NS = "{http://www.w3.org/2000/svg}"
XLINK_HREF = "{http://www.w3.org/1999/xlink}href"
MIN_FONT_PX = 9.33  # 7 pt at 96 dpi
INK = "#2d3142"
ACCENT_RE = re.compile(
    r"#bf4520\b|rgba?\(\s*191\s*,\s*69\s*,\s*32\s*[,)]", re.IGNORECASE
)
WHITE = {"#fff", "#ffffff", "white", "rgb(255,255,255)"}
SHAPES = {"rect", "circle", "ellipse", "polygon"}
EDGES = {"path", "line", "polyline"}
NON_RENDERED = {"defs", "marker", "symbol", "pattern", "clipPath", "mask"}
OVERLAP_LIMIT = 0.20
CHAR_W = 0.55


def _tag(el):
    return el.tag[len(SVG_NS):] if el.tag.startswith(SVG_NS) else el.tag


def _num(value, default=None):
    if value is None:
        return default
    m = re.match(r"\s*(-?[0-9]*\.?[0-9]+)\s*(px)?\s*$", str(value))
    return float(m.group(1)) if m else default


def _style(el):
    out = {}
    for part in (el.get("style") or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _attr(el, name):
    st = _style(el)
    return st[name] if name in st else el.get(name)


def _translate(el):
    tr = el.get("transform") or ""
    dx = dy = 0.0
    pat = r"translate\(\s*([-0-9.eE]+)(?:[\s,]+([-0-9.eE]+))?\s*\)"
    for m in re.finditer(pat, tr):
        dx += float(m.group(1))
        dy += float(m.group(2) or 0)
    return dx, dy


def _walk(el, inherited, offset, in_defs, out):
    """Collect (element, inherited props, absolute translate, in_defs)."""
    props = dict(inherited)
    for name in ("font-size", "font-family", "text-anchor", "fill", "stroke"):
        v = _attr(el, name)
        if v is not None:
            props[name] = v
    dx, dy = _translate(el)
    off = (offset[0] + dx, offset[1] + dy)
    defs = in_defs or _tag(el) in NON_RENDERED
    out.append((el, props, off, defs))
    for child in el:
        _walk(child, props, off, defs, out)


def _text_of(el):
    return " ".join("".join(el.itertext()).split())


def _norm_color(v):
    return re.sub(r"\s+", "", (v or "").lower())


def _is_sans(fam):
    return fam is not None and fam.strip().strip("'\"").lower() == "sans-serif"


def check_svg(path, max_width, max_height, max_accent_nodes=2, max_nodes=9,
              require_terms=()):
    """Return a list of failure strings (empty list = pass)."""
    errors = []
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return ["parse error: %s" % exc]
    if _tag(root) != "svg":
        return ["root element is not <svg>"]

    # size and viewBox
    vb = root.get("viewBox")
    if vb:
        vx, vy, vw, vh = (float(t) for t in re.split(r"[\s,]+", vb.strip()))
    else:
        vx = vy = 0.0
        vw, vh = _num(root.get("width"), 0), _num(root.get("height"), 0)
    width = _num(root.get("width"), vw)
    height = _num(root.get("height"), vh)
    if width > max_width:
        errors.append("width %g > %g" % (width, max_width))
    if height > max_height:
        errors.append("height %g > %g" % (height, max_height))
    if vw > max_width or vh > max_height:
        errors.append("viewBox %gx%g exceeds %gx%g"
                      % (vw, vh, max_width, max_height))

    # external references
    no_ns = re.sub(r'xmlns(:\w+)?\s*=\s*"[^"]*"', "", raw)
    if re.search(r"https?://", no_ns, re.IGNORECASE):
        errors.append("external reference: http(s):// URL present")
    if re.search(r"@import", raw, re.IGNORECASE):
        errors.append("external reference: @import present")
    for m in re.finditer(r"url\(\s*['\"]?([^)'\"]*)", raw, re.IGNORECASE):
        if not m.group(1).startswith("#"):
            errors.append("external reference: url(%s)" % m.group(1))

    nodes = []
    _walk(root, {}, (0.0, 0.0), False, nodes)

    texts = []
    accent_nodes = node_count = solid_edges = dashed_edges = 0
    white_bg = False
    for el, props, (ox, oy), in_defs in nodes:
        tag = _tag(el)
        if tag == "image":
            href = el.get("href") or el.get(XLINK_HREF) or ""
            if not (href.startswith("#") or href.startswith("data:")):
                errors.append("external reference: <image href=%r>" % href)
        if tag == "style":
            for fam in re.findall(r"font-family\s*:\s*([^;}]+)", el.text or ""):
                if not _is_sans(fam):
                    errors.append("font-family %r in <style> is not generic "
                                  "sans-serif" % fam.strip())
        fam = _attr(el, "font-family")
        if fam is not None and not _is_sans(fam):
            errors.append("font-family %r is not generic sans-serif" % fam)
        if in_defs:
            continue
        dash = _attr(el, "stroke-dasharray")
        dashed = dash is not None and dash.strip().lower() not in ("none", "", "0")
        fill = _norm_color(_attr(el, "fill"))
        stroke = _norm_color(_attr(el, "stroke"))
        if tag in SHAPES:
            if tag == "rect":
                x, y = _num(el.get("x"), 0), _num(el.get("y"), 0)
                w, h = _num(el.get("width"), 0), _num(el.get("height"), 0)
                if (x + ox <= vx and y + oy <= vy and w >= vw and h >= vh
                        and fill in WHITE):
                    white_bg = True
            if ACCENT_RE.search(fill) or ACCENT_RE.search(stroke):
                accent_nodes += 1
            # A node is a shape with a visible solid outline: group frames are
            # dashed, label backdrops and the canvas have no stroke.
            if stroke and stroke != "none" and not dashed:
                node_count += 1
        if tag in EDGES and stroke and stroke != "none":
            if dashed:
                dashed_edges += 1
            else:
                solid_edges += 1
        if tag == "text":
            content = _text_of(el)
            size = _num(props.get("font-size"))
            if size is None:
                errors.append("text %r has no px font-size" % content)
                size = 16.0
            elif size < MIN_FONT_PX:
                errors.append("text %r font-size %g px < %g px"
                              % (content, size, MIN_FONT_PX))
            if not _is_sans(props.get("font-family")):
                errors.append("text %r font-family %r is not generic sans-serif"
                              % (content, props.get("font-family")))
            ax = _num(el.get("x"), 0) + ox
            ay = _num(el.get("y"), 0) + oy
            if not (vx <= ax <= vx + vw and vy <= ay <= vy + vh):
                errors.append("text %r anchor (%g,%g) outside viewBox"
                              % (content, ax, ay))
            w = len(content) * CHAR_W * size
            anchor = (props.get("text-anchor") or "start").strip()
            if anchor == "middle":
                left = ax - w / 2
            elif anchor == "end":
                left = ax - w
            else:
                left = ax
            texts.append((content, left, ay - size, w, size))

    if not white_bg:
        errors.append("no white background rect covering the viewBox")
    if INK not in raw.lower():
        errors.append("ink colour %s not used" % INK)
    if accent_nodes > max_accent_nodes:
        errors.append("%d accent-coloured shapes > %d"
                      % (accent_nodes, max_accent_nodes))
    if node_count > max_nodes:
        errors.append("%d nodes > %d" % (node_count, max_nodes))
    if solid_edges < 1:
        errors.append("no solid edge (hot path)")
    if dashed_edges < 1:
        errors.append("no dashed edge (off hot path)")

    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            a, b = texts[i], texts[j]
            ix = min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1])
            iy = min(a[2] + a[4], b[2] + b[4]) - max(a[2], b[2])
            if ix <= 0 or iy <= 0:
                continue
            smaller = min(a[3] * a[4], b[3] * b[4])
            if smaller > 0 and ix * iy > OVERLAP_LIMIT * smaller:
                errors.append("texts %r and %r overlap %.0f%% of the smaller box"
                              % (a[0], b[0], 100 * ix * iy / smaller))

    alltext = " ".join(_text_of(el) for el, _p, _o, d in nodes
                       if _tag(el) == "text" and not d).lower()
    for term in require_terms:
        if term.lower() not in alltext:
            errors.append("required term %r missing" % term)
    return errors


# Helvetica/Arial advance widths (1/1000 em) for ASCII 32..126; other glyphs
# use 556 (a digit). Bold text is widened by BOLD_FACTOR.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333,
         278, 278] + [556] * 10 + [278, 278, 584, 584, 584, 556, 1015, 667, 667,
         722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
         778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
         556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222,
         833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
         334, 260, 334, 584]
BOLD_FACTOR = 1.08


def text_width(content, size, bold=False):
    """Estimated rendered width in px of `content` at `size` px (Helvetica)."""
    units = sum(_HELV[ord(c) - 32] if 32 <= ord(c) <= 126 else 556
                for c in content)
    return units * size / 1000.0 * (BOLD_FACTOR if bold else 1.0)


def svg_items(path):
    """Rendered texts, lines and rects of an SVG with absolute coordinates.

    texts: dict(text, x, y, size, anchor, bold, left, top, right, bottom)
    lines: dict(x1, y1, x2, y2, stroke, dashed, marker_start, marker_end)
    rects: dict(x, y, w, h, fill, stroke, dashed)
    """
    root = ET.parse(path).getroot()
    nodes = []
    _walk(root, {}, (0.0, 0.0), False, nodes)
    texts, lines, rects = [], [], []
    for el, props, (ox, oy), in_defs in nodes:
        if in_defs:
            continue
        tag = _tag(el)
        dash = _attr(el, "stroke-dasharray")
        dashed = dash is not None and dash.strip().lower() not in ("none", "", "0")
        if tag == "text":
            content = _text_of(el)
            size = _num(props.get("font-size"), 16.0)
            weight = (_attr(el, "font-weight") or "normal").strip().lower()
            bold = weight == "bold" or (weight.isdigit() and int(weight) >= 600)
            x, y = _num(el.get("x"), 0) + ox, _num(el.get("y"), 0) + oy
            w = text_width(content, size, bold)
            anchor = (props.get("text-anchor") or "start").strip()
            left = x - w / 2 if anchor == "middle" else x - w if anchor == "end" else x
            # ascent ~0.75 em above the baseline, descent ~0.25 em below
            texts.append(dict(text=content, x=x, y=y, size=size, anchor=anchor,
                              bold=bold, left=left, right=left + w,
                              top=y - 0.75 * size, bottom=y + 0.25 * size))
        elif tag == "line":
            lines.append(dict(
                x1=_num(el.get("x1"), 0) + ox, y1=_num(el.get("y1"), 0) + oy,
                x2=_num(el.get("x2"), 0) + ox, y2=_num(el.get("y2"), 0) + oy,
                stroke=_norm_color(_attr(el, "stroke")), dashed=dashed,
                marker_start=_attr(el, "marker-start"),
                marker_end=_attr(el, "marker-end")))
        elif tag == "rect":
            rects.append(dict(
                x=_num(el.get("x"), 0) + ox, y=_num(el.get("y"), 0) + oy,
                w=_num(el.get("width"), 0), h=_num(el.get("height"), 0),
                fill=_norm_color(_attr(el, "fill")),
                stroke=_norm_color(_attr(el, "stroke")), dashed=dashed))
    return texts, lines, rects


def check_pdf(path, pages=1):
    """Return failures: must start with %PDF and have /Count == pages."""
    with open(path, "rb") as fh:
        data = fh.read()
    errors = []
    if not data.startswith(b"%PDF"):
        errors.append("%s does not start with %%PDF" % path)
    counts = [int(c) for c in re.findall(rb"/Count\s+(\d+)", data)]
    if not counts or max(counts) != pages:
        errors.append("%s page count %s != %d" % (path, counts or "missing", pages))
    return errors


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a paper figure SVG.")
    ap.add_argument("svg")
    ap.add_argument("--max-width", type=float, required=True)
    ap.add_argument("--max-height", type=float, required=True)
    ap.add_argument("--max-accent-nodes", type=int, default=2)
    ap.add_argument("--max-nodes", type=int, default=9)
    ap.add_argument("--require-term", action="append", default=[])
    ap.add_argument("--pdf")
    a = ap.parse_args(argv)
    errors = check_svg(a.svg, a.max_width, a.max_height, a.max_accent_nodes,
                       a.max_nodes, a.require_term)
    if a.pdf:
        errors += check_pdf(a.pdf)
    for e in errors:
        print("FAIL: " + e, file=sys.stderr)
    if not errors:
        print("OK: " + a.svg)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
