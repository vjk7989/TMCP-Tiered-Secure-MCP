#!/usr/bin/env python3
"""FG3: checks for paper/figures/ledger.{svg,pdf,html} (ADR-021, spec §8).

Run: python -I tests/figures/test_ledger_fig.py -v
Left panel: permissioned ledger; right panel: transparency log baseline.
Text extents use Helvetica/Arial advance widths (check_figure.text_width).
"""
import os
import sys
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_figure  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
FIG = os.path.join(ROOT, "paper", "figures")
SVG = os.path.join(FIG, "ledger.svg")
PDF = os.path.join(FIG, "ledger.pdf")
HTML = os.path.join(FIG, "ledger.html")
MAX_W, MAX_H = 672, 230
MIN_TEXT_PX = 9.33
EPS = 0.5  # px tolerance for containment
TERMS = ["3f+1", "2f+1", "tx_root", "RegisterTool", "Revoke", "AnchorAudit",
         "light proof", "Merkle path", "STH", "sig_op", "inclusion proof",
         "Equivocation", "split view"]
# Terms that belong to one side only (lower-case substring match).
LEDGER_ONLY = ["3f+1", "2f+1", "validator", "tx_root", "registertool",
               "anchoraudit", "light proof", "role key", "equivocation",
               "header hash", "double signers", "proposer"]
TRANSLOG_ONLY = ["sth", "sig_op", "inclusion proof", "operator", "split view"]
# AC flow order, top to bottom (lower-case substrings, one text each).
LEDGER_FLOW = ["3f+1", "header {height, prev, ts, proposer, tx_root}",
               "registertool, revoke, anchoraudit", "votes:", "light proof",
               "client checks quorum", "header hash per height",
               "equivocation", "double signers"]
TRANSLOG_FLOW = ["one operator", "{size, root, ts, sig_op}",
                 "inclusion proof", "client checks path and sig_op",
                 "split view", "both sths verify"]


def inside(t, r, eps=EPS):
    return (t["left"] >= r["x"] - eps and t["right"] <= r["x"] + r["w"] + eps
            and t["top"] >= r["y"] - eps and t["bottom"] <= r["y"] + r["h"] + eps)


def anchor_inside(t, r):
    return r["x"] <= t["x"] <= r["x"] + r["w"] and r["y"] <= t["y"] <= r["y"] + r["h"]


def rect_inside(a, b, eps=EPS):
    return (a["x"] >= b["x"] - eps and a["y"] >= b["y"] - eps
            and a["x"] + a["w"] <= b["x"] + b["w"] + eps
            and a["y"] + a["h"] <= b["y"] + b["h"] + eps)


class LedgerFigureTests(unittest.TestCase):
    """FG3 acceptance criteria on the real figure."""

    @classmethod
    def setUpClass(cls):
        cls.texts, cls.lines, cls.rects = check_figure.svg_items(SVG)
        with open(SVG, encoding="utf-8") as fh:
            cls.raw = fh.read()
        with open(HTML, encoding="utf-8") as fh:
            cls.html = fh.read()

    # helpers ---------------------------------------------------------------
    def find(self, needle, texts=None):
        texts = self.texts if texts is None else texts
        hits = [t for t in texts if needle in t["text"].lower()]
        self.assertEqual(len(hits), 1, "expected one text containing %r, got %r"
                         % (needle, [h["text"] for h in hits]))
        return hits[0]

    def title(self, prefix):
        hits = [t for t in self.texts if t["text"].startswith(prefix)]
        self.assertEqual(len(hits), 1, "panel title %r" % prefix)
        return hits[0]

    def frame(self, title_prefix):
        """The panel frame: the largest rect that holds the panel title."""
        t = self.title(title_prefix)
        cands = [r for r in self.rects if anchor_inside(t, r)
                 and r["w"] < MAX_W - 1]
        self.assertTrue(cands, "no panel frame around %r" % title_prefix)
        return max(cands, key=lambda r: r["w"] * r["h"])

    def frames(self):
        return self.frame("Permissioned ledger"), self.frame("Transparency log")

    def boxes(self, frame):
        """Content boxes inside a panel, top to bottom."""
        out = [r for r in self.rects if r is not frame and rect_inside(r, frame)]
        return sorted(out, key=lambda r: r["y"])

    def panel_texts(self, frame):
        return [t for t in self.texts if anchor_inside(t, frame)]

    def is_accent(self, r):
        return bool(check_figure.ACCENT_RE.search(r["stroke"] or "")
                    or check_figure.ACCENT_RE.search(r["fill"] or ""))

    # checker: size, colours, fonts, refs, accents, nodes, terms; PDF --------
    def test_svg_passes_checker(self):
        errors = check_figure.check_svg(SVG, MAX_W, MAX_H, max_accent_nodes=2,
                                        max_nodes=9, require_terms=TERMS)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_svg_is_double_column_672_by_at_most_230(self):
        root = ET.parse(SVG).getroot()
        self.assertEqual(float(root.get("width")), MAX_W)
        self.assertLessEqual(float(root.get("height")), MAX_H)
        self.assertGreater(float(root.get("height")), 0)

    def test_white_background(self):
        bg = [r for r in self.rects if r["w"] >= MAX_W and r["x"] == 0]
        self.assertTrue(bg, "no full-width background rect")
        self.assertIn(bg[0]["fill"], ("#ffffff", "#fff", "white"))

    def test_pdf_one_page(self):
        self.assertEqual(check_figure.check_pdf(PDF, pages=1), [])

    def test_html_embeds_svg_without_remote_refs(self):
        self.assertIn("<svg", self.html)
        self.assertNotIn("@import", self.html)
        for bad in ("src=\"http", "href=\"http", "url(http"):
            self.assertNotIn(bad, self.html)

    # text ------------------------------------------------------------------
    def test_required_terms_present(self):
        alltext = " ".join(t["text"] for t in self.texts).lower()
        for term in TERMS:
            self.assertIn(term.lower(), alltext, term)

    def test_text_at_least_min_size(self):
        self.assertTrue(self.texts)
        for t in self.texts:
            self.assertGreaterEqual(t["size"], MIN_TEXT_PX, t["text"])

    def test_no_internal_project_references(self):
        for src, name in ((self.raw, "svg"), (self.html, "html")):
            self.assertNotIn("ADR", src, name)
            self.assertNotIn("adr-", src.lower(), name)
            self.assertNotIn("todo.md", src.lower(), name)
            self.assertNotIn("spec §", src.lower(), name)

    # panels ----------------------------------------------------------------
    def test_two_disjoint_panels_left_ledger_right_translog(self):
        left, right = self.frames()
        self.assertLessEqual(left["x"] + left["w"], right["x"],
                             "ledger panel must be left of the translog panel")
        self.assertGreaterEqual(left["x"], 0)
        self.assertLessEqual(right["x"] + right["w"], MAX_W)

    def test_every_text_sits_in_exactly_one_panel(self):
        left, right = self.frames()
        for t in self.texts:
            n = sum(1 for f in (left, right) if inside(t, f))
            self.assertEqual(n, 1, "text %r in %d panels" % (t["text"], n))

    def test_left_panel_holds_only_ledger_texts(self):
        left, _ = self.frames()
        texts = self.panel_texts(left)
        joined = " ".join(t["text"] for t in texts).lower()
        for term in LEDGER_ONLY:
            self.assertIn(term, joined, "ledger term %r not in left panel" % term)
        for t in texts:
            for term in TRANSLOG_ONLY:
                self.assertNotIn(term, t["text"].lower(),
                                 "translog term %r in left panel: %r"
                                 % (term, t["text"]))

    def test_right_panel_holds_only_translog_texts(self):
        _, right = self.frames()
        texts = self.panel_texts(right)
        joined = " ".join(t["text"] for t in texts).lower()
        for term in TRANSLOG_ONLY:
            self.assertIn(term, joined, "translog term %r not in right panel" % term)
        for t in texts:
            for term in LEDGER_ONLY:
                self.assertNotIn(term, t["text"].lower(),
                                 "ledger term %r in right panel: %r"
                                 % (term, t["text"]))

    # flow order ------------------------------------------------------------
    def check_flow(self, frame, flow):
        texts = self.panel_texts(frame)
        seq = [self.find(n, texts) for n in flow]
        ys = [t["y"] for t in seq]
        self.assertEqual(ys, sorted(ys), [(t["text"][:24], t["y"]) for t in seq])
        self.assertEqual(len(set(ys)), len(ys), "two steps share a y coordinate")

    def test_ledger_flow_top_to_bottom(self):
        self.check_flow(self.frames()[0], LEDGER_FLOW)

    def test_translog_flow_top_to_bottom(self):
        self.check_flow(self.frames()[1], TRANSLOG_FLOW)

    def test_ledger_block_fields(self):
        t = self.find("header {")
        inner = t["text"][t["text"].index("{") + 1:t["text"].index("}")]
        self.assertEqual([f.strip() for f in inner.split(",")],
                         ["height", "prev", "ts", "proposer", "tx_root"])
        txs = self.find("registertool")["text"]
        self.assertEqual([f.strip() for f in txs.split(":", 1)[1].split(",")],
                         ["RegisterTool", "Revoke", "AnchorAudit"])

    def test_light_proof_parts(self):
        t = self.find("light proof")["text"]
        rhs = t.split("=", 1)[1]
        self.assertEqual([p.strip() for p in rhs.split("+")],
                         ["header", "votes", "tx", "Merkle path"])

    def test_sth_fields(self):
        t = self.find("{size, root")
        inner = t["text"][t["text"].index("{") + 1:t["text"].index("}")]
        self.assertEqual([f.strip() for f in inner.split(",")],
                         ["size", "root", "ts", "sig_op"])

    def test_ledger_client_check_names_quorum_path_role_key(self):
        t = self.find("client checks quorum")["text"].lower()
        for part in ("quorum", "merkle path", "role key"):
            self.assertIn(part, t)

    def test_split_view_says_same_size_and_both_verify(self):
        _, right = self.frames()
        last = self.boxes(right)[-1]
        joined = " ".join(t["text"] for t in self.texts
                          if anchor_inside(t, last)).lower()
        for part in ("split view", "undetected", "same size", "both", "verify"):
            self.assertIn(part, joined)

    def test_equivocation_names_double_signers_same_height(self):
        left, _ = self.frames()
        last = self.boxes(left)[-1]
        joined = " ".join(t["text"] for t in self.texts
                          if anchor_inside(t, last)).lower()
        for part in ("equivocation", "same height", "double signers", "named"):
            self.assertIn(part, joined)

    # boxes: accent, dashed, arrows, containment ----------------------------
    def test_accent_boxes_are_last_box_of_each_panel(self):
        accents = []
        for f in self.frames():
            boxes = self.boxes(f)
            self.assertGreaterEqual(len(boxes), 2)
            self.assertTrue(self.is_accent(boxes[-1]),
                            "last box at y=%g is not accent" % boxes[-1]["y"])
            for b in boxes[:-1]:
                self.assertFalse(self.is_accent(b), "accent box at y=%g" % b["y"])
            accents.append(boxes[-1])
        all_accent = [r for r in self.rects if self.is_accent(r)]
        self.assertEqual(len(all_accent), 2, "exactly two accent boxes")

    def test_dashed_boxes_hold_client_checks(self):
        for f, needle in zip(self.frames(), ("client checks quorum",
                                             "client checks path and sig_op")):
            dashed = [b for b in self.boxes(f) if b["dashed"]]
            self.assertEqual(len(dashed), 1, "one dashed check box per panel")
            t = self.find(needle)
            self.assertTrue(inside(t, dashed[0]), "%r not in dashed box" % needle)
            if needle.startswith("client checks quorum"):
                self.assertTrue(inside(self.find("header hash per height"),
                                       dashed[0]))
            # the check box is the one just above the accent result box
            self.assertIs(self.boxes(f)[-2], dashed[0])

    def test_data_boxes_are_solid(self):
        for f in self.frames():
            for b in self.boxes(f):
                if b["dashed"]:
                    continue
                joined = " ".join(t["text"] for t in self.texts
                                  if anchor_inside(t, b)).lower()
                self.assertNotIn("client checks", joined)

    def test_arrows_link_consecutive_boxes(self):
        for f in self.frames():
            boxes = self.boxes(f)
            for a, b in zip(boxes, boxes[1:]):
                hits = [ln for ln in self.lines if ln["marker_end"]
                        and abs(ln["y1"] - (a["y"] + a["h"])) <= 1
                        and abs(ln["y2"] - b["y"]) <= 1
                        and a["x"] <= ln["x1"] <= a["x"] + a["w"]]
                self.assertEqual(len(hits), 1, "no arrow between boxes y=%g and"
                                 " y=%g" % (a["y"], b["y"]))
                ln = hits[0]
                self.assertGreater(ln["y2"], ln["y1"], "arrow must point down")
                # leaving the local check is dashed, data hand-offs are solid
                self.assertEqual(ln["dashed"], a["dashed"],
                                 "arrow style y=%g" % ln["y1"])

    def test_all_text_inside_its_box(self):
        for f in self.frames():
            for b in self.boxes(f):
                for t in self.texts:
                    if anchor_inside(t, b):
                        self.assertTrue(inside(t, b), "text %r (%.1f..%.1f, "
                                        "%.1f..%.1f) overflows box x=%g y=%g w=%g "
                                        "h=%g" % (t["text"], t["left"], t["right"],
                                                  t["top"], t["bottom"], b["x"],
                                                  b["y"], b["w"], b["h"]))

    def test_every_non_title_text_is_in_a_box(self):
        titles = {self.title("Permissioned ledger")["text"],
                  self.title("Transparency log")["text"]}
        boxes = self.boxes(self.frames()[0]) + self.boxes(self.frames()[1])
        for t in self.texts:
            if t["text"] in titles:
                continue
            self.assertTrue(any(inside(t, b) for b in boxes),
                            "text %r outside every box" % t["text"])

    def test_boxes_do_not_overlap(self):
        for f in self.frames():
            boxes = self.boxes(f)
            for a, b in zip(boxes, boxes[1:]):
                self.assertLessEqual(a["y"] + a["h"], b["y"] + EPS)


class HelperEdgeTests(unittest.TestCase):
    """Boundary behaviour of the local containment helpers."""

    def test_rect_inside_boundary(self):
        outer = dict(x=0, y=0, w=10, h=10)
        self.assertTrue(rect_inside(dict(outer), outer))
        self.assertFalse(rect_inside(dict(x=0, y=0, w=11, h=10), outer))
        self.assertFalse(rect_inside(dict(x=-1, y=0, w=5, h=5), outer))

    def test_anchor_inside_edges(self):
        r = dict(x=0, y=0, w=10, h=10)
        self.assertTrue(anchor_inside(dict(x=10, y=10), r))
        self.assertFalse(anchor_inside(dict(x=10.01, y=5), r))


if __name__ == "__main__":
    unittest.main()
