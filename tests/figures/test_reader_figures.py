#!/usr/bin/env python3
"""FIG: reader figures (today-vs-tmcp, system, layers) and the named-build appendix.

Run: python -I tests/figures/test_reader_figures.py -v
Facts come from paper/data/attacks.csv, paper/sections/formal.tex, docs/spec.md and crates/.
"""
import csv
import os
import re
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_figure  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
PAPER = os.path.join(ROOT, "paper")
FIG = os.path.join(PAPER, "figures")
CSV = os.path.join(PAPER, "data", "attacks.csv")
ICONS = os.path.join(FIG, "ICONS.md")
MAIN_TEX = os.path.join(PAPER, "main.tex")
APPENDIX = os.path.join(PAPER, "sections", "appendix.tex")
FORMAL = os.path.join(PAPER, "sections", "formal.tex")
SPEC = os.path.join(ROOT, "docs", "spec.md")
CRATES = os.path.join(ROOT, "crates")
BUILD = os.path.join(PAPER, "build")
ANON_PDF = os.path.join(BUILD, "main.pdf")
NAMED_PDF = os.path.join(BUILD, "main-named.pdf")
REF_PDF = "G:/pavii-ade/research/tmcp/paper/build/main.pdf"  # reference build of main

MAX_W, MAX_H = 672, 420
# Minimal node / accent limits that pass (pinned; today-vs-tmcp limits come from the AC).
LIMITS = {
    "today-vs-tmcp": (60, 8),
    "system": (9, 2),
    "layers": (7, 2),
}
# git checkout writes the SVG and PDF in sequence, so a fresh clone can give the PDF an mtime
# a few ms older than its SVG. 2 s also covers coarse filesystem timestamps (FAT).
MTIME_TOL_S = 2.0
# -ing words that are technical nouns, not verb forms.
ING_ALLOW = {
    "pinning": "tool pinning / tier pinning: name of a TMCP mechanism",
    "sampling": "MCP sampling: name of an MCP protocol feature",
}
# First path data of each inline Tabler icon (stable prefix of the upstream SVG).
ICON_SIG = {
    "user": "M8 7a4 4 0 1 0 8 0",
    "robot": "M6 6a2 2 0 0 1 2 -2h8",
    "server": "M3 7a3 3 0 0 1 3 -3h12",
    "database": "M4 6a8 3 0 1 0 16 0",
    "shield-lock": "M12 3a12 12 0 0 0 8.5 3",
    "lock": "M5 13a2 2 0 0 1 2 -2h10",
    "key": "M16.555 3.843",
    "hexagon": "M19.875 6.27a2.225 2.225",
    "file-text": "M14 3v4a1 1 0 0 0 1 1h4",
}
ID_RE = re.compile(r"\bA\d+[ab]?\b")
SVG_NS = "{http://www.w3.org/2000/svg}"
# ADR-050: paper-writing guide. The attack grid, layers and system figures move into the
# body; the appendix keeps today-vs-tmcp and four graphs (was 8).
CAPTION_COUNT = 5
APPENDIX_GRAPHICS = ["figures/today-vs-tmcp.pdf"]
# {label: (body section, graphic or None)} figures that ADR-050 moves out of the appendix
MOVED_TO_BODY = {
    "fig:attacks": ("eval", None),
    "fig:layers": ("background", "figures/layers.pdf"),
    "fig:system": ("design", "figures/system.pdf"),
}


def svg_path(name):
    return os.path.join(FIG, name + ".svg")


def pdf_path(name):
    return os.path.join(FIG, name + ".pdf")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def texts(name):
    """List of dicts {x, y, s} for every <text> element (tspans joined)."""
    root = ET.parse(svg_path(name)).getroot()
    out = []
    for el in root.iter(SVG_NS + "text"):
        out.append({"x": float(el.get("x", 0)), "y": float(el.get("y", 0)),
                    "s": " ".join("".join(el.itertext()).split())})
    return out


def load_csv():
    rows = {}
    with open(CSV, encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            rows[(r["scenario"], r["tier"])] = r["outcome"]
    return rows


VERB = {"blocked": "blocked", "blocks": "blocked", "flagged": "flagged",
        "flags": "flagged", "passes": "passed", "passed": "passed"}


def parse_outcome(s):
    """Return (lite, full) outcomes for one outcome label of today-vs-tmcp.svg.

    'X: blocked' -> both tiers; 'LITE flags, FULL blocks' -> per tier;
    'FULL ...: blocked' -> FULL only, LITE n/a.
    """
    pairs = re.findall(r"\b(LITE|FULL)\s+(\w+)", s)
    if len(pairs) == 2 and {p[0] for p in pairs} == {"LITE", "FULL"}:
        d = {t: VERB.get(w.lower()) for t, w in pairs}
        if None in d.values():
            raise ValueError("unknown outcome verb in %r" % s)
        return d["LITE"], d["FULL"]
    words = s.split()
    if not words:
        raise ValueError("empty outcome label")
    last = VERB.get(words[-1].lower())
    if last is None:
        raise ValueError("unknown outcome verb in %r" % s)
    if words[0] == "FULL":
        return "n/a", last
    return last, last


def icons_in(name):
    raw = read(svg_path(name))
    found = set()
    for d in re.findall(r'<path d="([^"]*)"', raw):
        for icon, sig in ICON_SIG.items():
            if d.startswith(sig):
                found.add(icon)
    return found


def icons_listed():
    sections, cur = {}, None
    for line in read(ICONS).splitlines():
        m = re.match(r"##\s+(\S+)\.svg\s*$", line)
        if m:
            cur = m.group(1)
            sections[cur] = set()
        elif cur and re.match(r"-\s+[a-z][a-z0-9-]*\s*$", line):
            sections[cur].add(line[1:].strip())
    return sections


def pdftotext(path):
    exe = shutil.which("pdftotext")
    if not exe:
        raise unittest.SkipTest("pdftotext not found")
    if not os.path.isfile(path):
        raise unittest.SkipTest("%s not built" % path)
    res = subprocess.run([exe, "-enc", "UTF-8", path, "-"], capture_output=True, timeout=120)
    if res.returncode != 0:
        raise AssertionError("pdftotext %s failed: %s" % (path, res.stderr[-400:]))
    return res.stdout.decode("utf-8", "replace")


def squash(s):
    return re.sub(r"\s+", "", s)


class FigureCheckTests(unittest.TestCase):
    """AC1: checker, PDF freshness, self-contained, plain text style."""

    def test_check_figure_passes_with_pinned_limits(self):
        for name, (nodes, accent) in LIMITS.items():
            with self.subTest(name):
                errs = check_figure.check_svg(svg_path(name), MAX_W, MAX_H,
                                              max_accent_nodes=accent, max_nodes=nodes)
                errs += check_figure.check_pdf(pdf_path(name))
                self.assertEqual(errs, [])

    def test_limits_are_minimal(self):
        # Boundary: one node or one accent shape less must fail (today-vs-tmcp limits are AC-fixed).
        for name, (nodes, accent) in LIMITS.items():
            if name == "today-vs-tmcp":
                continue
            with self.subTest(name):
                e1 = check_figure.check_svg(svg_path(name), MAX_W, MAX_H,
                                            max_accent_nodes=accent, max_nodes=nodes - 1)
                e2 = check_figure.check_svg(svg_path(name), MAX_W, MAX_H,
                                            max_accent_nodes=accent - 1, max_nodes=nodes)
                self.assertTrue(any("nodes >" in e for e in e1), e1)
                self.assertTrue(any("accent" in e for e in e2), e2)

    def test_cli_exit_zero(self):
        for name, (nodes, accent) in LIMITS.items():
            with self.subTest(name):
                res = subprocess.run(
                    [sys.executable, "-I", os.path.join(HERE, "check_figure.py"), svg_path(name),
                     "--max-width", str(MAX_W), "--max-height", str(MAX_H),
                     "--max-nodes", str(nodes), "--max-accent-nodes", str(accent),
                     "--pdf", pdf_path(name)], capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_pdf_exists_and_not_older_than_svg(self):
        for name in LIMITS:
            with self.subTest(name):
                self.assertTrue(os.path.isfile(pdf_path(name)))
                age = os.path.getmtime(svg_path(name)) - os.path.getmtime(pdf_path(name))
                self.assertLessEqual(age, MTIME_TOL_S, "PDF older than SVG by %.3f s" % age)

    def test_no_image_or_external_href(self):
        for name in LIMITS:
            with self.subTest(name):
                raw = read(svg_path(name))
                self.assertNotIn("<image", raw)
                for href in re.findall(r'\bhref\s*=\s*"([^"]*)"', raw):
                    self.assertTrue(href.startswith("#"), href)
                self.assertNotRegex(raw, r"https?://(?!www\.w3\.org/)")

    def test_no_semicolon_in_visible_text(self):
        for name in LIMITS:
            for t in texts(name):
                with self.subTest(name=name, text=t["s"]):
                    self.assertNotIn(";", t["s"])

    def test_no_ing_words_except_allowed_nouns(self):
        for name in LIMITS:
            for t in texts(name):
                for w in re.findall(r"[A-Za-z]+", t["s"]):
                    if w.lower().endswith("ing") and len(w) > 4:
                        with self.subTest(name=name, word=w):
                            self.assertIn(w.lower(), ING_ALLOW, t["s"])


class AttackFactTests(unittest.TestCase):
    """AC2: attack ids and outcomes match attacks.csv."""

    @classmethod
    def setUpClass(cls):
        cls.rows = load_csv()
        cls.ids = {k[0] for k in cls.rows}

    def test_csv_has_expected_ids(self):
        want = {"A1a", "A1b", "A3b"} | {"A%d" % i for i in range(2, 12)}
        self.assertEqual(self.ids, want)

    def test_every_shown_id_exists_in_csv(self):
        for name in ("today-vs-tmcp", "layers"):
            shown = set()
            for t in texts(name):
                shown |= set(ID_RE.findall(t["s"]))
            with self.subTest(name):
                self.assertTrue(shown, "no attack ids found")
                self.assertEqual(shown - self.ids, set())

    def _outcomes(self):
        ts = texts("today-vs-tmcp")
        at = {(t["x"], t["y"]): t["s"] for t in ts}
        out = {}
        for t in ts:
            if re.fullmatch(r"A\d+[ab]?", t["s"]) and (t["x"] + 28, t["y"]) in at:
                out[t["s"]] = at[(t["x"] + 28, t["y"])]
        return out

    def test_today_outcome_list_covers_all_ids(self):
        self.assertEqual(set(self._outcomes()), self.ids)

    def test_today_outcomes_match_csv(self):
        for aid, label in sorted(self._outcomes().items()):
            with self.subTest(aid=aid, label=label):
                lite, full = parse_outcome(label)
                self.assertEqual(lite, self.rows[(aid, "lite")])
                self.assertEqual(full, self.rows[(aid, "full")])

    def test_today_tier_labels_present(self):
        words = {t["s"] for t in texts("today-vs-tmcp")}
        self.assertIn("LITE", words)
        self.assertIn("FULL", words)

    def test_a1b_shown_as_passing(self):
        self.assertEqual(parse_outcome(self._outcomes()["A1b"]), ("passed", "passed"))
        lay = [t["s"] for t in texts("layers") if "A1b" in t["s"]]
        self.assertTrue(any("passes" in s for s in lay), lay)

    def _layers_lists(self):
        ts = texts("layers")
        head = [t for t in ts if t["s"].startswith("Adds over LITE")]
        self.assertEqual(len(head), 1)
        col = sorted((t for t in ts if t["x"] == head[0]["x"]), key=lambda t: t["y"])
        joined = " ".join(t["s"] for t in col)
        m = re.search(r"Adds over LITE:(.*?)Blocks:(.*?)Flags:(.*)$", joined)
        self.assertIsNotNone(m, joined)
        return [set(ID_RE.findall(g)) for g in m.groups()]

    def test_layers_blocks_flags_match_lite(self):
        _, blocks, flags = self._layers_lists()
        lite = {a: self.rows[(a, "lite")] for a in self.ids}
        self.assertEqual(blocks, {a for a, o in lite.items() if o == "blocked"})
        self.assertEqual(flags, {a for a, o in lite.items() if o == "flagged"})
        self.assertNotIn("A1b", blocks | flags)

    def test_layers_adds_over_lite_match_full(self):
        adds, _, _ = self._layers_lists()
        want = {a for a in self.ids if self.rows[(a, "full")] == "blocked"
                and self.rows[(a, "lite")] != "blocked"}
        self.assertEqual(adds, want)

    def test_parse_outcome_rejects_empty_and_unknown(self):
        with self.assertRaises(ValueError):
            parse_outcome("")
        with self.assertRaises(ValueError):
            parse_outcome("cert issuer: maybe")
        self.assertEqual(parse_outcome("FULL ctx hash: blocked"), ("n/a", "blocked"))
        self.assertEqual(parse_outcome("LITE passes, FULL blocks"), ("passed", "blocked"))


class SystemFactTests(unittest.TestCase):
    """AC3: quorum numbers and transaction kinds."""

    def test_quorum_numbers_consistent(self):
        joined = " ".join(t["s"] for t in texts("system"))
        mk = re.search(r"k = 2f\+1 = (\d+)", joined)
        mn = re.search(r"N = 3f\+1 = (\d+)", joined)
        self.assertIsNotNone(mk, joined)
        self.assertIsNotNone(mn, joined)
        k, n = int(mk.group(1)), int(mn.group(1))
        self.assertEqual((n - 1) % 3, 0)
        f = (n - 1) // 3
        self.assertEqual((k, n), (2 * f + 1, 3 * f + 1))
        self.assertEqual((k, n), (3, 4))
        validators = {t["s"] for t in texts("system") if re.fullmatch(r"V\d+", t["s"])}
        self.assertEqual(len(validators), n)

    def test_tx_kinds_exist_in_spec_or_crates(self):
        joined = " ".join(t["s"] for t in texts("system"))
        corpus = read(SPEC)
        for dp, _, fs in os.walk(CRATES):
            if "target" in dp.split(os.sep):
                continue
            for f in fs:
                if f.endswith(".rs"):
                    corpus += read(os.path.join(dp, f))
        for kind in ("RegisterTool", "Revoke", "AnchorAudit"):
            with self.subTest(kind):
                self.assertRegex(joined, r"\b%s\b" % kind)
                self.assertRegex(corpus, r"\b%s\b" % kind)


class IconNoticeTests(unittest.TestCase):
    """AC4: ICONS.md lists each icon per figure and names both MIT sources."""

    def test_icons_listed_per_figure(self):
        listed = icons_listed()
        for name in LIMITS:
            with self.subTest(name):
                self.assertIn(name, listed)
                used = icons_in(name)
                self.assertTrue(used, "no known icon found")
                self.assertEqual(used, listed[name])

    def test_licence_names_and_urls(self):
        txt = read(ICONS)
        tab = [l for l in txt.splitlines() if "Tabler Icons" in l and "MIT" in l]
        self.assertTrue(tab)
        self.assertIn("https://github.com/tabler/tabler-icons", txt)
        dd = [l for l in txt.splitlines() if "diagram-design" in l and "MIT" in l]
        self.assertTrue(dd)
        self.assertIn("https://github.com/cathrynlavery/diagram-design", txt)


class AppendixTests(unittest.TestCase):
    """AC5: appendix only in the named build, anonymous build unchanged, data-driven graphs."""

    def test_appendix_included_only_under_named(self):
        lines = read(MAIN_TEX).splitlines()
        hits = [l for l in lines if "sections/appendix" in l]
        self.assertEqual(hits, [r"\ifdefined\named\input{sections/appendix}\fi"])
        for f in os.listdir(os.path.join(PAPER, "sections")):
            if f.endswith(".tex") and f != "appendix.tex":
                with self.subTest(f):
                    self.assertNotIn("sections/appendix",
                                     read(os.path.join(PAPER, "sections", f)))

    def test_anonymous_pdf_text_equals_reference(self):
        # ADR-050: paper-writing guide. ADR-049 drops the anonymous submission, so the
        # anonymous text no longer has to equal the old reference build.
        self.skipTest("obsolete after ADR-049: the body changes with the paper-writing guide")
        if not os.path.isfile(REF_PDF):
            self.skipTest("reference build missing: " + REF_PDF)
        if os.path.isfile(ANON_PDF):
            for src in (MAIN_TEX, APPENDIX):
                self.assertGreaterEqual(os.path.getmtime(ANON_PDF), os.path.getmtime(src),
                                        "paper/build/main.pdf older than %s" % src)
        self.assertEqual(pdftotext(ANON_PDF), pdftotext(REF_PDF))

    def test_anonymous_pdf_has_no_appendix(self):
        self.assertNotIn("figures for readers", pdftotext(ANON_PDF).lower())

    def test_named_pdf_has_appendix_and_captions(self):
        caps = re.findall(r"\\caption\{([^{}]*)\}", read(APPENDIX))
        self.assertEqual(len(caps), CAPTION_COUNT)
        if os.path.isfile(NAMED_PDF):
            self.assertGreaterEqual(os.path.getmtime(NAMED_PDF), os.path.getmtime(APPENDIX))
        txt = squash(pdftotext(NAMED_PDF))
        # IEEEtran sets appendix headings in upper case.
        self.assertIn(squash("Figures for Readers").lower(), txt.lower())
        for c in caps:
            with self.subTest(c[:40]):
                self.assertIn(squash(c), txt)

    def test_g5_numbers_match_formal(self):
        formal = read(FORMAL)
        q = re.search(r"LITE has (\d+) queries, FULL has (\d+) and revocation has (\d+)", formal)
        m = re.search(r"LITE has (\d+) mutants, FULL has (\d+) and revocation has (\d+)", formal)
        self.assertIsNotNone(q)
        self.assertIsNotNone(m)
        self.assertEqual(q.groups(), ("7", "10", "5"))
        self.assertEqual(m.groups(), ("16", "17", "8"))
        app = read(APPENDIX)
        for g in (q.groups(), m.groups()):
            with self.subTest(g):
                self.assertIn("coordinates{(LITE,%s) (FULL,%s) (Revocation,%s)}" % g, app)
        total = sum(int(x) for x in m.groups())
        self.assertIn("All %d mutants falsify" % total, formal)
        self.assertIn("All %d mutants falsify" % total, app)

    def test_graphs_read_csv_via_pgfplotstableread(self):
        app = read(APPENDIX)
        files = re.findall(r"\\pgfplotstableread(?:\[[^\]]*\])?\{([^}]*)\}", app)
        # ADR-050: paper-writing guide. The attack grid moved into eval.tex, so the appendix
        # no longer reads data/attacks.csv; the body figure does (checked here).
        self.assertEqual(set(files), {"data/msg_overhead.csv", "data/ledger.csv"})
        self.assertRegex(read(os.path.join(PAPER, "sections", "eval.tex")),
                         r"\\pgfplotstableread(?:\[[^\]]*\])?\{data/attacks\.csv\}")
        for f in files:
            with self.subTest(f):
                self.assertTrue(os.path.isfile(os.path.join(PAPER, f)))
        g5 = {"(LITE,7) (FULL,10) (Revocation,5)", "(LITE,16) (FULL,17) (Revocation,8)"}
        for body in re.findall(r"coordinates\s*\{([^}]*)\}", app):
            if re.search(r"\(\s*[^,()]+,\s*-?[0-9.]+\s*\)", body):
                with self.subTest(body):
                    self.assertIn(body.strip(), g5, "hand-typed coordinates")
        self.assertNotRegex(app, r"\\addplot[^;]*table\s*\{\s*[0-9]")

    def test_moved_figures_are_in_the_body_not_the_appendix(self):
        # ADR-050: paper-writing guide. today-vs-tmcp is the only diagram left in the appendix.
        app = read(APPENDIX)
        self.assertEqual(re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]*)\}", app),
                         APPENDIX_GRAPHICS)
        for old in ("fig:app-attacks", "fig:app-layers", "fig:app-system"):
            with self.subTest(old):
                self.assertNotIn(old, app)
        for label, (sec, graphic) in MOVED_TO_BODY.items():
            with self.subTest(label):
                body = read(os.path.join(PAPER, "sections", sec + ".tex"))
                self.assertEqual(body.count("\\label{%s}" % label), 1)
                self.assertNotIn("\\label{%s}" % label, app)
                if graphic:
                    self.assertIn("{%s}" % graphic, body)

    def test_appendix_figures_exist(self):
        for f in re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]*)\}", read(APPENDIX)):
            with self.subTest(f):
                self.assertTrue(f.startswith("figures/") and f.endswith(".pdf"), f)
                self.assertTrue(os.path.isfile(os.path.join(PAPER, f)))


if __name__ == "__main__":
    unittest.main()
