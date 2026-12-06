#!/usr/bin/env python3
"""FG2: checks for paper/figures/handshake.{svg,pdf,html} (ADR-021, spec §5).

Run: python -I tests/figures/test_handshake.py -v
Text extents use Helvetica/Arial advance widths (check_figure.text_width).
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_figure  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
FIG = os.path.join(ROOT, "paper", "figures")
SVG = os.path.join(FIG, "handshake.svg")
PDF = os.path.join(FIG, "handshake.pdf")
HTML = os.path.join(FIG, "handshake.html")
SCRATCH = os.path.normpath("G:/pavii-ade/.cache/tmp/figtests")
MAX_W, MAX_H = 672, 260
TERMS = ["tmcp_hello", "tiers_offered", "epk_c", "tmcp_server", "sig_s",
         "tmcp_finish", "sig_c", "HKDF", "sid", "nonce", "mac", "FULL"]
EPS = 0.5  # px tolerance for containment


def inside(t, r, eps=EPS):
    return (t["left"] >= r["x"] - eps and t["right"] <= r["x"] + r["w"] + eps
            and t["top"] >= r["y"] - eps and t["bottom"] <= r["y"] + r["h"] + eps)


def anchor_inside(t, r):
    return r["x"] <= t["x"] <= r["x"] + r["w"] and r["y"] <= t["y"] <= r["y"] + r["h"]


class HelperUnitTests(unittest.TestCase):
    """The new checker helpers (svg_items, text_width) on small inputs."""

    @classmethod
    def setUpClass(cls):
        os.makedirs(SCRATCH, exist_ok=True)

    def items(self, name, body):
        path = os.path.join(SCRATCH, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg" width="100" '
                     'height="50" viewBox="0 0 100 50">%s</svg>' % body)
        return check_figure.svg_items(path)

    def test_text_width_empty_is_zero(self):
        self.assertEqual(check_figure.text_width("", 10), 0)

    def test_text_width_scales_and_bold_wider(self):
        w = check_figure.text_width("mac", 10)
        self.assertAlmostEqual(w, (833 + 556 + 500) / 100.0)
        self.assertGreater(check_figure.text_width("mac", 10, bold=True), w)
        self.assertGreater(check_figure.text_width("\u2016", 10), 0)

    def test_empty_svg_has_no_items(self):
        self.assertEqual(self.items("e.svg", ""), ([], [], []))

    def test_translate_and_anchor(self):
        t, l, r = self.items("tr.svg", (
            '<g transform="translate(10,5)" font-size="10">'
            '<text x="50" y="20" text-anchor="middle">ab</text>'
            '<line x1="0" y1="0" x2="5" y2="0" stroke="#000" marker-end="url(#a)"/>'
            '<rect x="1" y="2" width="3" height="4" stroke="#000" '
            'stroke-dasharray="2,2"/></g>'))
        self.assertEqual((t[0]["x"], t[0]["y"]), (60, 25))
        self.assertAlmostEqual(t[0]["left"] + t[0]["right"], 120)
        self.assertEqual((l[0]["x1"], l[0]["y1"], l[0]["x2"]), (10, 5, 15))
        self.assertEqual(l[0]["marker_end"], "url(#a)")
        self.assertIsNone(l[0]["marker_start"])
        self.assertTrue(r[0]["dashed"])
        self.assertEqual((r[0]["x"], r[0]["y"]), (11, 7))

    def test_defs_are_skipped(self):
        t, l, r = self.items("defs.svg", '<defs><rect width="1" height="1"/></defs>')
        self.assertEqual(r, [])

    def test_containment_boundary(self):
        r = dict(x=0, y=0, w=100, h=20)
        t = dict(left=0, right=100, top=0, bottom=20)
        self.assertTrue(inside(t, r))
        self.assertFalse(inside(dict(t, right=101), r))
        self.assertFalse(inside(dict(t, left=-1), r))


class HandshakeFigureTests(unittest.TestCase):
    """FG2 acceptance criteria on the real figure."""

    @classmethod
    def setUpClass(cls):
        cls.texts, cls.lines, cls.rects = check_figure.svg_items(SVG)
        with open(SVG, encoding="utf-8") as fh:
            cls.raw = fh.read()

    def label(self, prefix):
        hits = [t for t in self.texts if t["text"].startswith(prefix)]
        self.assertEqual(len(hits), 1, "expected one label starting %r, got %r"
                         % (prefix, [h["text"] for h in hits]))
        return hits[0]

    def containing(self, needle):
        hits = [t for t in self.texts if needle in t["text"]]
        self.assertTrue(hits, "no text containing %r" % needle)
        return hits[0]

    def lane_x(self, name):
        return self.label(name)["x"]

    def arrow_below(self, label):
        """The first solid, marked line under a message label."""
        cands = [ln for ln in self.lines
                 if not ln["dashed"] and (ln["marker_end"] or ln["marker_start"])
                 and abs(ln["y1"] - ln["y2"]) < 1 and ln["y1"] > label["y"]]
        self.assertTrue(cands, "no solid arrow under %r" % label["text"])
        return min(cands, key=lambda ln: ln["y1"])

    def arrow_head_x(self, ln):
        return ln["x2"] if ln["marker_end"] else ln["x1"]

    def arrow_tail_x(self, ln):
        return ln["x1"] if ln["marker_end"] else ln["x2"]

    def full_band(self):
        full = self.containing("FULL only")
        bands = [r for r in self.rects if r["dashed"] and anchor_inside(full, r)]
        self.assertEqual(len(bands), 1, "FULL-only band not found")
        return bands[0]

    def dashed_boxes(self):
        band = self.full_band()
        return [r for r in self.rects if r["dashed"] and r is not band]

    # checker: size, colours, fonts, refs, accents, terms; PDF
    def test_svg_passes_checker(self):
        errors = check_figure.check_svg(SVG, MAX_W, MAX_H, max_accent_nodes=2,
                                        max_nodes=9, require_terms=TERMS)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_svg_is_double_column_672_wide(self):
        import xml.etree.ElementTree as ET
        root = ET.parse(SVG).getroot()
        self.assertEqual(float(root.get("width")), 672)
        self.assertLessEqual(float(root.get("height")), 260)

    def test_pdf_one_page(self):
        self.assertEqual(check_figure.check_pdf(PDF, pages=1), [])

    def test_html_exists_without_remote_refs(self):
        with open(HTML, encoding="utf-8") as fh:
            html = fh.read()
        self.assertNotIn("@import", html)
        for bad in ("src=\"http", "href=\"http", "url(http"):
            self.assertNotIn(bad, html)

    # no double-bar glyph anywhere (SVG text, title, desc, HTML)
    def test_no_double_bar_glyph(self):
        for t in self.texts:
            self.assertNotIn("\u2016", t["text"])
        self.assertNotIn("\u2016", self.raw)
        with open(HTML, encoding="utf-8") as fh:
            self.assertNotIn("\u2016", fh.read())
        self.assertNotIn("&#8214;", self.raw.lower())
        self.assertNotIn("&#x2016;", self.raw.lower())

    # message fields per spec §5
    def test_message_fields(self):
        expect = {
            "tmcp_hello": ["v", "tiers_offered", "nc", "epk_c"],
            "tmcp_server": ["cert", "tool_records", "tier", "ns", "epk_s", "sig_s"],
            "tmcp_finish": ["ctx", "sig_c"],
        }
        for name, fields in expect.items():
            body = self.label(name)["text"]
            inner = body[body.index("{") + 1:body.index("}")]
            got = [f.strip() for f in inner.split(",")]
            self.assertEqual(got, fields, name)
        data = self.containing("tmcp{")["text"]
        inner = data[data.index("tmcp{") + 5:data.rindex("}")]
        self.assertEqual([f.strip() for f in inner.split(",")],
                         ["sid", "dir", "ts", "nonce", "[origin]", "[ctx]", "mac"])

    # order: hello < server < client check/derive < finish < server check < data
    def test_message_order_top_to_bottom(self):
        seq = [self.label("tmcp_hello"), self.label("tmcp_server"),
               self.containing("check cert"), self.containing("HKDF"),
               self.label("tmcp_finish"), self.containing("delegation chain"),
               self.containing("tmcp{")]
        ys = [t["y"] for t in seq]
        self.assertEqual(ys, sorted(ys), [(t["text"][:20], t["y"]) for t in seq])
        self.assertEqual(len(set(ys)), len(ys), "two steps share a y coordinate")

    def test_arrows_follow_message_order(self):
        names = ["tmcp_hello", "tmcp_server", "tmcp_finish"]
        ys = [self.arrow_below(self.label(n))["y1"] for n in names]
        ys.append(self.arrow_below(self.containing("tmcp{"))["y1"])
        self.assertEqual(ys, sorted(ys))

    # arrow direction (marker end) between lanes
    def test_hello_points_client_to_server(self):
        cx, sx = self.lane_x("Client"), self.lane_x("Server")
        ln = self.arrow_below(self.label("tmcp_hello"))
        self.assertLess(abs(self.arrow_tail_x(ln) - cx), 5)
        self.assertLess(abs(self.arrow_head_x(ln) - sx), 5)

    def test_server_points_server_to_client(self):
        cx, sx = self.lane_x("Client"), self.lane_x("Server")
        ln = self.arrow_below(self.label("tmcp_server"))
        self.assertLess(abs(self.arrow_tail_x(ln) - sx), 5)
        self.assertLess(abs(self.arrow_head_x(ln) - cx), 5,
                        "tmcp_server marker must sit at the client lane")

    def test_finish_and_data_point_client_to_server(self):
        cx, sx = self.lane_x("Client"), self.lane_x("Server")
        for t in (self.label("tmcp_finish"), self.containing("tmcp{")):
            ln = self.arrow_below(t)
            self.assertLess(abs(self.arrow_tail_x(ln) - cx), 5, t["text"])
            self.assertLess(abs(self.arrow_head_x(ln) - sx), 5, t["text"])

    def test_wire_arrows_are_solid(self):
        for t in (self.label("tmcp_hello"), self.label("tmcp_server"),
                  self.label("tmcp_finish"), self.containing("tmcp{")):
            self.assertFalse(self.arrow_below(t)["dashed"], t["text"])

    # local checks are dashed boxes on the correct lane
    def test_local_checks_in_dashed_boxes(self):
        boxes = self.dashed_boxes()
        cx, sx = self.lane_x("Client"), self.lane_x("Server")
        for needle, lane in (("check cert", cx), ("HKDF", cx),
                             ("delegation chain", sx)):
            t = self.containing(needle)
            box = [r for r in boxes if anchor_inside(t, r)]
            self.assertEqual(len(box), 1, "%r not in a dashed box" % needle)
            self.assertTrue(box[0]["x"] <= lane <= box[0]["x"] + box[0]["w"],
                            "%r box does not cover its lane" % needle)

    def test_text_inside_dashed_boxes_stays_inside(self):
        for r in self.dashed_boxes() + [self.full_band()]:
            for t in self.texts:
                if anchor_inside(t, r):
                    self.assertTrue(inside(t, r), "text %r (%.1f..%.1f, %.1f..%.1f) "
                                    "overflows box x=%g y=%g w=%g h=%g"
                                    % (t["text"], t["left"], t["right"], t["top"],
                                       t["bottom"], r["x"], r["y"], r["w"], r["h"]))

    # FULL-only band
    def test_full_band_contains_finish_and_server_check(self):
        band = self.full_band()
        for t in (self.label("tmcp_finish"), self.containing("delegation chain")):
            self.assertTrue(inside(t, band), "%r outside FULL band" % t["text"])
        ln = self.arrow_below(self.label("tmcp_finish"))
        self.assertTrue(band["y"] <= ln["y1"] <= band["y"] + band["h"])

    def test_lite_parts_outside_full_band(self):
        band = self.full_band()
        for t in (self.label("tmcp_hello"), self.label("tmcp_server"),
                  self.containing("HKDF"), self.containing("tmcp{")):
            self.assertFalse(anchor_inside(t, band), "%r inside FULL band" % t["text"])

    def test_full_band_is_accent(self):
        band = self.full_band()
        self.assertTrue(check_figure.ACCENT_RE.search(band["stroke"]))


if __name__ == "__main__":
    unittest.main()
