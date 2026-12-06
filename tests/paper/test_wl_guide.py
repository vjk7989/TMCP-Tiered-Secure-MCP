"""WL tests: the paper-writing guide applied to paper 1 (ADR-050). Stdlib only.

Run: python -I -m pytest tests/paper/test_wl_guide.py -q

AC 1 teaser: numbers in paper/figures/teaser.svg equal the data, the intro refers to it
before its float, and check_figure passes with the developer's limits.
AC 2 colour code: main.tex defines each colour once with the hex of the guide, the
eval and appendix plots use the named styles, the sans font is set by file name.
AC 3 narrative: the three points (why it matters, why these experiments, what the
results show) are present word for word and add no number.
AC 4 figure order: in both PDFs each new body figure sits on or after the page of its
first reference, and no body page is nearly empty.
"""

import csv
import re
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
SECTIONS = PAPER / "sections"
DATA = PAPER / "data"
FIG = PAPER / "figures"
BUILD = PAPER / "build"
MAIN = PAPER / "main.tex"
TEASER_SVG = FIG / "teaser.svg"
TEASER_PDF = FIG / "teaser.pdf"
CHECK_FIGURE = ROOT / "tests" / "figures" / "check_figure.py"
ICONS = FIG / "ICONS.md"
SVG_NS = "{http://www.w3.org/2000/svg}"

# check_figure limits the developer used for the teaser (WL-1)
TEASER_LIMITS = {"max-width": 672, "max-height": 346, "max-accent-nodes": 6, "max-nodes": 40}

# .wl-brief.md colour code. wldetected is the light shade the old appendix grid used for
# "detected" (applight #D5DAE6); the guide keeps the same shade logic for it.
COLOURS = {
    "wlplain": "8B97B3", "wllite": "2E5AA8", "wlfull": "BF4520",
    "wlledgerfour": "BF4520", "wlledgerthirteen": "E8A48B", "wllog": "8B97B3",
    "wlblocked": "2D3142", "wlflagged": "8B97B3", "wlpassed": "EFB29C",
    "wldetected": "D5DAE6",
}
# named pgfplots style -> colour it must use
STYLES = {
    "tier plain": "wlplain", "tier lite": "wllite", "tier full": "wlfull",
    "sys ledger4": "wlledgerfour", "sys ledger13": "wlledgerthirteen", "sys translog": "wllog",
    "outcome blocked": "wlblocked", "outcome flagged": "wlflagged", "outcome passed": "wlpassed",
    "outcome na": "white",
}
# teaser SVG fill -> attack outcome (same colour code)
OUTCOME_FILL = {"#2d3142": "blocked", "#8b97b3": "flagged", "#efb29c": "passed", "#ffffff": "n/a"}
OUTCOME_ORDER = ["blocked", "flagged", "passed", "n/a"]
TIER_FILL = {"plain": "#8b97b3", "LITE": "#2e5aa8", "FULL": "#bf4520"}
RAW_COLOURS = r"\b(?:red|blue|green|cyan|magenta|yellow|orange|violet|purple|brown|teal|olive|lime|pink|darkgray|lightgray)\b"

INTRO_POINT = ("The problem matters because tools change in silence in real registries~\\cite{kraishan2026drift}, "
               "and MCP pins no tools, so a client cannot detect the change.")
EVAL_OPENING = [
    "We run three experiments.",
    "The attack suite asks whether each tier stops each attack, and whether the anchor stops a split view.",
    "The per-message test asks what each tier costs for one message.",
    "The ledger test asks what the quorum costs against a transparency log.",
]
# {eval subsection title: closing "result" sentences, in order}
EVAL_CLOSING = {
    "Attacks": [
        "The result is that each tier stops the scenarios that its mechanisms cover.",
        "With at most $f$ faulty validators the ledger quorum blocks a split view, and the log only detects it.",
    ],
    "Per-Message Cost": [
        "The result is that each tier adds microseconds to a message, and FULL adds more than LITE.",
    ],
    "Ledger and Transparency Log": [
        "The result is that the quorum costs more time than the log.",
        "This is the cost of the guarantee against a split view with at most $f$ faulty validators.",
    ],
}
# {label: (section, first words of the caption)} the new body figures
BODY_FIGURES = {
    "fig:teaser": ("intro", "Top: today, a poisoned tool, a fake server"),
    "fig:layers": ("background", "The protocol stack. MCP has no message authentication"),
    "fig:system": ("design", "The parts of TMCP. The client library and the server"),
    "fig:attacks": ("eval", "Outcome of each attack scenario in each tier."),
}
MIN_PAGE_FILL = 0.30


# ---------------------------------------------------------------- helpers
def read(p):
    return Path(p).read_text(encoding="utf-8").replace("\r\n", "\n")


def section(name):
    return read(SECTIONS / f"{name}.tex")


def no_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def squash(text):
    return "".join(text.split())


def attack_counts():
    """Counter of (tier, outcome) from attacks.csv."""
    with open(DATA / "attacks.csv", encoding="utf-8", newline="") as fh:
        return Counter((r["tier"], r["outcome"]) for r in csv.DictReader(fh))


def ledger_p50(system, n, batch):
    with open(DATA / "ledger.csv", encoding="utf-8", newline="") as fh:
        rows = [r for r in csv.DictReader(fh)
                if r["system"] == system and r["n"] == str(n) and r["batch"] == str(batch)]
    if len(rows) != 1:
        raise AssertionError(f"ledger.csv: {len(rows)} rows for {system},{n},{batch}")
    return rows[0]["p50_us"]


def svg_items(path):
    """[(tag, attrib, text)] of the rendered rect and text elements, in document order."""
    root = ET.parse(path).getroot()
    out = []
    for el in root.iter():
        tag = el.tag.removeprefix(SVG_NS)
        if tag in ("rect", "text"):
            out.append((tag, el.attrib, (el.text or "").strip()))
    return out


def teaser_bars(items):
    """{tier: [(x, width, outcome, count)]} of the outcome bars (height 16 rects with a count)."""
    rows, tier_y = {}, {}
    texts = [(float(a["x"]), float(a["y"]), t) for tag, a, t in items if tag == "text"]
    for _, y, t in texts:
        if t in TIER_FILL:
            tier_y[t] = y
    for tag, a, _ in items:
        if tag != "rect" or a.get("height") != "16" or float(a["x"]) >= 230:
            continue
        x, y, w = float(a["x"]), float(a["y"]), float(a["width"])
        tier = [k for k, ty in tier_y.items() if y < ty <= y + 16]
        if len(tier) != 1:
            raise AssertionError(f"bar at y={y}: tier rows {tier}")
        inside = [t for tx, ty, t in texts if x <= tx <= x + w and y < ty <= y + 16 and t.isdigit()]
        if len(inside) != 1:
            raise AssertionError(f"bar at x={x}, y={y}: count labels {inside}")
        rows.setdefault(tier[0], []).append((x, w, OUTCOME_FILL[a["fill"].lower()], int(inside[0])))
    return {k: sorted(v) for k, v in rows.items()}


def run_check_figure(**limits):
    args = [sys.executable, "-I", str(CHECK_FIGURE), str(TEASER_SVG), "--pdf", str(TEASER_PDF)]
    for k, v in limits.items():
        args += [f"--{k}", str(v)]
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")


def pdftotext(pdf, layout=False):
    exe = shutil.which("pdftotext")
    if exe is None:
        raise unittest.SkipTest("pdftotext not found")
    if not pdf.is_file():
        raise unittest.SkipTest(f"{pdf.name} not built")
    r = subprocess.run([exe, "-enc", "UTF-8", *(["-layout"] if layout else []), str(pdf), "-"],
                       capture_output=True)
    if r.returncode != 0:
        raise AssertionError(f"pdftotext {pdf.name} failed: {r.stderr.decode(errors='replace')}")
    return r.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")


def pages(pdf, layout=False):
    out = pdftotext(pdf, layout).split("\f")
    if out and not out[-1].strip():
        out.pop()  # text after the final form feed
    return out


def pdf_font_names(pdf):
    """BaseFont names in a PDF, including compressed object streams (stdlib zlib)."""
    if not pdf.is_file():
        raise unittest.SkipTest(f"{pdf.name} not built")
    raw = pdf.read_bytes()
    names = set(re.findall(rb"/BaseFont\s*/([A-Za-z0-9+_-]+)", raw))
    for m in re.finditer(rb"stream\r?\n", raw):
        try:
            data = zlib.decompressobj().decompress(raw[m.end():m.end() + 1_000_000])
        except zlib.error:
            continue
        names |= set(re.findall(rb"/BaseFont\s*/([A-Za-z0-9+_-]+)", data))
    return {n.decode().split("+")[-1] for n in names}


def figure_number(page_texts, caption_start):
    """(figure number, page index) of the caption that starts with caption_start."""
    key = re.escape(squash(caption_start))
    hits = []
    for i, p in enumerate(page_texts):
        for m in re.finditer(r"Fig\.(\d+)\." + key, squash(p)):
            hits.append((int(m.group(1)), i))
    if len(hits) != 1:
        raise AssertionError(f"caption {caption_start!r}: found {hits}")
    return hits[0]


def first_reference_page(page_texts, number):
    for i, p in enumerate(page_texts):
        if re.search(r"Figure%d(?!\d)" % number, squash(p)):
            return i
    return None


def subsections(text):
    """{subsection title: body} of a section."""
    parts = re.split(r"\\subsection\{([^}]*)\}", text)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


def prose_lines(text):
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("%")]


# ---------------------------------------------------------------- helper edges
class HelperEdges(unittest.TestCase):
    def test_squash_and_empty(self):
        self.assertEqual(squash(" a\n b\t"), "ab")
        self.assertEqual(squash(""), "")

    def test_first_reference_page_needs_the_exact_number(self):
        self.assertEqual(first_reference_page(["Figure 12 shows", "Figure 1 shows"], 1), 1)
        self.assertIsNone(first_reference_page([], 1))
        self.assertIsNone(first_reference_page(["Fig. 1. caption"], 1))

    def test_figure_number_rejects_missing_and_duplicate(self):
        self.assertEqual(figure_number(["x", "Fig. 3. The parts of X"], "The parts of X"), (3, 1))
        with self.assertRaises(AssertionError):
            figure_number(["no caption"], "The parts of X")
        with self.assertRaises(AssertionError):
            figure_number(["Fig. 3. The parts", "Fig. 4. The parts"], "The parts")

    def test_subsections_split(self):
        self.assertEqual(subsections(""), {})
        self.assertEqual(subsections("a\\subsection{X}b\\subsection{Y}c"), {"X": "b", "Y": "c"})


# ---------------------------------------------------------------- AC 1: teaser
class TestTeaser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = svg_items(TEASER_SVG)
        cls.texts = [t for tag, _, t in cls.items if tag == "text"]
        cls.bars = teaser_bars(cls.items)
        cls.counts = attack_counts()
        cls.intro = section("intro")

    def test_outcome_counts_match_attacks_csv(self):
        for tier, csv_tier in (("plain", "plain"), ("LITE", "lite"), ("FULL", "full")):
            with self.subTest(tier=tier):
                got = {o: c for _, _, o, c in self.bars[tier]}
                want = {o: c for (t, o), c in self.counts.items() if t == csv_tier}
                self.assertEqual(got, want)

    def test_counts_are_the_measured_ones(self):
        # the brief states the expected split; a CSV change would show here too
        flat = {t: [c for _, _, _, c in v] for t, v in self.bars.items()}
        self.assertEqual(flat, {"plain": [11, 2], "LITE": [7, 2, 2, 2], "FULL": [11, 1, 1]})

    def test_each_tier_row_sums_to_all_scenarios(self):
        scenarios = sum(c for (t, _), c in self.counts.items() if t == "plain")
        self.assertEqual(scenarios, 13)
        for tier, segs in self.bars.items():
            with self.subTest(tier=tier):
                self.assertEqual(sum(c for _, _, _, c in segs), scenarios)

    def test_segments_follow_the_outcome_order_and_scale(self):
        widths = set()
        for tier, segs in self.bars.items():
            with self.subTest(tier=tier):
                order = [o for _, _, o, _ in segs]
                self.assertEqual(order, sorted(order, key=OUTCOME_ORDER.index))
                for x, w, _, c in segs:
                    widths.add(round(w / c, 3))
                # segments touch: no gap and no overlap
                for (x1, w1, _, _), (x2, _, _, _) in zip(segs, segs[1:]):
                    self.assertAlmostEqual(x1 + w1, x2, places=3)
        self.assertEqual(len(widths), 1, f"bar width per scenario differs: {widths}")

    def test_headline_full_blocks_matches(self):
        full_blocked = self.counts[("full", "blocked")]
        self.assertIn(f"Attacks: FULL blocks {full_blocked} of 13", self.texts)

    def test_ledger_numbers_match_ledger_csv(self):
        l4, log = ledger_p50("ledger", 4, 1), ledger_p50("translog", 1, 1)
        self.assertEqual((l4, log), ("679", "60"))
        self.assertIn(f"{l4} \u00b5s", self.texts)
        self.assertIn(f"{log} \u00b5s", self.texts)

    def test_ledger_bars_scale_with_the_times(self):
        bars = {a["fill"].lower(): float(a["width"]) for tag, a, _ in self.items
                if tag == "rect" and a.get("height") == "16" and 230 < float(a["x"]) < 450}
        self.assertEqual(set(bars), {"#bf4520", "#8b97b3"})  # ledger N=4 accent, log grey
        ratio = bars["#bf4520"] / bars["#8b97b3"]
        self.assertAlmostEqual(ratio, int(ledger_p50("ledger", 4, 1)) / int(ledger_p50("translog", 1, 1)),
                               delta=0.02 * ratio)

    def test_proof_numbers_match_formal(self):
        formal = section("formal")
        q = re.search(r"The (\d+) queries form", formal)
        m = re.search(r"All (\d+) mutants falsify", formal)
        self.assertIsNotNone(q)
        self.assertIsNotNone(m)
        self.assertIn("Every query is true.", formal)
        self.assertIn(f"{q.group(1)}/{q.group(1)}", self.texts)
        self.assertIn(m.group(1), self.texts)
        self.assertEqual((q.group(1), m.group(1)), ("22", "41"))

    def test_tier_swatches_use_the_colour_code(self):
        for i, (tag, a, t) in enumerate(self.items):
            if tag == "text" and t in TIER_FILL:
                swatch = self.items[i - 1]
                with self.subTest(tier=t):
                    self.assertEqual(swatch[0], "rect")
                    self.assertEqual(swatch[1]["fill"].lower(), TIER_FILL[t])

    def test_description_and_caption_carry_the_same_numbers(self):
        root = ET.parse(TEASER_SVG).getroot()
        desc = root.find(SVG_NS + "desc").text
        cap = re.search(r"\\caption\{(.*?)\}\n\\label\{fig:teaser\}", self.intro, re.S).group(1)
        for text in (desc, cap):
            with self.subTest(text=text[:30]):
                self.assertIn("11 of 13", text)
                self.assertIn("679", text)
                self.assertIn("60", text)
                self.assertIn("22", text)
        self.assertIn("N=4", cap)

    def test_intro_refers_to_teaser_before_its_float(self):
        ref = self.intro.find("\\ref{fig:teaser}")
        m = re.search(r"\\begin\{figure\*\}(?:(?!\\end\{figure\*\}).)*?\\label\{fig:teaser\}", self.intro, re.S)
        self.assertGreaterEqual(ref, 0)
        self.assertIsNotNone(m)
        self.assertLess(ref, m.start())
        self.assertEqual(self.intro.count("\\label{fig:teaser}"), 1)
        self.assertIn("\\includegraphics[width=\\textwidth]{figures/teaser.pdf}", m.group(0))

    def test_teaser_is_the_first_float_of_the_paper(self):
        # Figure 1: no float in the intro comes before it
        first = re.search(r"\\begin\{(figure\*?|table\*?)\}.*?\\end\{\1\}", self.intro, re.S)
        self.assertIn("\\label{fig:teaser}", first.group(0))

    def test_check_figure_passes_with_the_developer_limits(self):
        r = run_check_figure(**TEASER_LIMITS)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_check_figure_rejects_one_pixel_less_height(self):
        r = run_check_figure(**dict(TEASER_LIMITS, **{"max-height": TEASER_LIMITS["max-height"] - 1}))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("height 346 > 345", r.stderr)

    def test_teaser_pdf_keeps_text_as_text(self):
        txt = squash(pdftotext(TEASER_PDF))
        for s in ("679", "60", "22/22", "41", "FULLblocks11of13"):
            with self.subTest(s=s):
                self.assertIn(s, txt)

    def test_icons_listed(self):
        block = read(ICONS).split("## teaser.svg", 1)[1].split("##", 1)[0]
        listed = re.findall(r"^- (\S+)", block, re.M)
        self.assertEqual(sorted(listed), ["database", "robot", "server", "shield-lock"])


# ---------------------------------------------------------------- AC 2: colour code
class TestColourCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.main = read(MAIN)
        cls.plots = {n: section(n) for n in ("eval", "appendix")}

    def test_each_colour_defined_once_with_the_guide_hex(self):
        defs = re.findall(r"\\definecolor\{(wl\w+)\}\{HTML\}\{([0-9A-Fa-f]{6})\}", self.main)
        self.assertEqual(Counter(n for n, _ in defs), Counter({n: 1 for n in COLOURS}))
        self.assertEqual({n: h.upper() for n, h in defs}, COLOURS)

    def test_no_colour_defined_in_a_section(self):
        for p in sorted(SECTIONS.glob("*.tex")):
            with self.subTest(file=p.name):
                self.assertNotIn("\\definecolor", read(p))

    def test_each_style_uses_its_colour(self):
        for style, colour in STYLES.items():
            with self.subTest(style=style):
                m = re.search(re.escape(style) + r"/\.style=\{([^\n]*)\},\n", self.main)
                self.assertIsNotNone(m, f"style {style!r} missing")
                self.assertRegex(m.group(1), r"\bfill=" + colour + r"\b")

    def test_same_condition_same_colour(self):
        # FULL and ledger N=4 share the accent; plain, log and flagged share the grey
        self.assertEqual(COLOURS["wlfull"], COLOURS["wlledgerfour"])
        self.assertEqual(COLOURS["wlplain"], COLOURS["wllog"])
        self.assertEqual(COLOURS["wlplain"], COLOURS["wlflagged"])

    def test_no_default_addplot_cycle(self):
        for name, text in self.plots.items():
            with self.subTest(file=name):
                self.assertNotIn("\\addplot+", text)
                bare = re.findall(r"\\addplot(?!\[)\s*(?:coordinates|table|\{)", no_comments(text))
                self.assertEqual(bare, [])

    def test_no_raw_colour_names(self):
        for name, text in self.plots.items():
            with self.subTest(file=name):
                self.assertEqual(re.findall(RAW_COLOURS, no_comments(text)), [])

    def test_every_addplot_names_a_style(self):
        styles = "|".join(re.escape(s) for s in STYLES)
        for name, text in self.plots.items():
            code = no_comments(text)
            opts = re.findall(r"\\addplot\[([^\]]*)\]", code)
            self.assertTrue(opts, f"{name}: no \\addplot")
            for o in opts:
                with self.subTest(file=name, opts=o):
                    self.assertRegex(o.strip(), r"^(?:#\d|" + styles + r")\b")
            # the style argument of each series macro call is a named style
            for macro, arg in re.findall(
                    r"\\(msgseries|ledgerseries|apptxseries|appohseries)\{\d+\}\{([^}]*)\}", code):
                with self.subTest(file=name, call=f"{macro}{{{arg}}}"):
                    self.assertRegex(arg, r"^(?:" + styles + r")\b")
            for arg in re.findall(r"\\appbar\{([^}]*)\}", code):
                with self.subTest(file=name, bar=arg):
                    self.assertRegex(arg, r"^(?:" + styles + r")\b")

    def test_series_order_matches_the_legend(self):
        ev = self.plots["eval"]
        self.assertRegex(ev, r"\\msgseries\{0\}\{tier plain\}\s*\\msgseries\{3\}\{tier lite\}\s*"
                             r"\\msgseries\{6\}\{tier full\}\s*\\legend\{Plain,LITE,FULL\}")
        self.assertRegex(ev, r"\\ledgerseries\{0\}\{sys ledger4\}\s*\\ledgerseries\{12\}\{sys ledger13\}\s*"
                             r"\\ledgerseries\{16\}\{sys translog\}\s*"
                             r"\\legend\{Ledger \$N=4\$,Ledger \$N=13\$,Translog\}")

    def test_attack_grid_uses_the_outcome_colours(self):
        ev = self.plots["eval"]
        for outcome, colour in (("blocked", "wlblocked"), ("flagged", "wlflagged"),
                                ("detected", "wldetected"), ("passed", "wlpassed"), ("n/a", "white")):
            with self.subTest(outcome=outcome):
                self.assertIn("\\expandafter\\def\\csname appfill%s\\endcsname{%s}" % (outcome, colour), ev)

    def test_sans_font_by_file_name(self):
        self.assertIn(
            "\\setsansfont{texgyreheros-regular.otf}[BoldFont=texgyreheros-bold.otf,"
            "ItalicFont=texgyreheros-italic.otf,BoldItalicFont=texgyreheros-bolditalic.otf]", self.main)
        self.assertEqual(self.main.count("\\setsansfont"), 1)
        self.assertNotRegex(self.main, r"\\setsansfont\{TeX Gyre")  # by file name, not family name
        self.assertIn("every axis/.append style={font=\\sffamily\\footnotesize}", self.main)
        self.assertIn("\\begin{tikzpicture}[x=1.1cm, y=-0.36cm, font=\\sffamily\\footnotesize]",
                      self.plots["eval"])

    def test_serif_body_and_sans_plots_in_both_pdfs(self):
        for pdf in ("main.pdf", "main-named.pdf"):
            with self.subTest(pdf=pdf):
                fonts = pdf_font_names(BUILD / pdf)
                self.assertIn("TeXGyreHeros-Regular", fonts)
                self.assertIn("TeXGyreTermes-Regular", fonts)


# ---------------------------------------------------------------- AC 3: narrative
class TestNarrative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.intro = section("intro")
        cls.eval = section("eval")
        cls.subs = subsections(cls.eval)

    def all_sentences(self):
        return [INTRO_POINT] + EVAL_OPENING + [s for v in EVAL_CLOSING.values() for s in v]

    def test_why_it_matters_in_the_intro(self):
        self.assertEqual(self.intro.count(INTRO_POINT + "\n"), 1)
        # it closes the paragraph of the measurement studies
        para = self.intro[:self.intro.index(INTRO_POINT)].rstrip().rsplit("\n\n", 1)[-1]
        self.assertIn("\\cite{kraishan2026drift}", para)
        self.assertIn("\\cite{li2026firstlook}", para)

    def test_why_these_experiments_opens_the_evaluation(self):
        head = "\\section{Evaluation}\\label{sec:eval}\n" + "\n".join(EVAL_OPENING) + "\n\\subsection{Setup}"
        self.assertTrue(self.eval.startswith(head), self.eval[:400])

    def test_one_question_per_experiment(self):
        self.assertEqual(len(EVAL_OPENING) - 1, 3)
        self.assertEqual(sum(s.count(" asks ") for s in EVAL_OPENING), 3)
        self.assertEqual(list(self.subs)[1:], list(EVAL_CLOSING))

    def test_what_the_results_show_closes_each_experiment(self):
        for title, closing in EVAL_CLOSING.items():
            with self.subTest(subsection=title):
                lines = prose_lines(self.subs[title])
                self.assertEqual(lines[-len(closing):], closing)
                for s in closing:
                    self.assertEqual(self.eval.count(s), 1)

    def test_quorum_qualifier_kept(self):
        for title in ("Attacks", "Ledger and Transparency Log"):
            with self.subTest(subsection=title):
                self.assertTrue(any("at most $f$ faulty validators" in s for s in EVAL_CLOSING[title]))

    def test_no_new_numbers(self):
        for s in self.all_sentences():
            with self.subTest(s=s[:40]):
                self.assertNotRegex(re.sub(r"\\cite\{[^}]*\}", "", s), r"\d")

    def test_each_sentence_once_in_the_paper(self):
        corpus = "".join(read(p) for p in sorted(SECTIONS.glob("*.tex")))
        for s in self.all_sentences():
            with self.subTest(s=s[:40]):
                self.assertEqual(corpus.count(s), 1)


# ---------------------------------------------------------------- AC 2/4: the moved attack grid
MOVE_BASE = "eaba133"  # the commit wl-int branched from: the grid was still in the appendix
GRID_RENAMES = [  # (old appendix text, new eval text): colour code and sans font only
    ("{appink}", "{wlblocked}"), ("{appmuted}", "{wlflagged}"),
    ("{applight}", "{wldetected}"), ("{appaccent}", "{wlpassed}"),
    ("B/appink/", "B/wlblocked/"), ("F/appmuted/", "F/wlflagged/"),
    ("D/applight/", "D/wldetected/"), ("P/appaccent/", "P/wlpassed/"),
    ("\\of\\appattackstab", "\\of\\attackstab"),
    ("font=\\footnotesize]", "font=\\sffamily\\footnotesize]"),
    ("applies to it.}", "applies to it, and FULL blocks or flags every scenario except A1b.}"),
    ("\\label{fig:app-attacks}", "\\label{fig:attacks}"),
]


class TestMovedAttackGrid(unittest.TestCase):
    """The attack grid moved from the appendix into eval.tex with only the listed changes."""

    @classmethod
    def setUpClass(cls):
        r = subprocess.run(["git", "show", f"{MOVE_BASE}:paper/sections/appendix.tex"],
                           cwd=ROOT, capture_output=True)
        if r.returncode != 0:
            raise unittest.SkipTest(f"git ref {MOVE_BASE} not available")
        old_app = r.stdout.decode("utf-8").replace("\r\n", "\n")
        rx = r"\\begin\{figure\}(?:(?!\\end\{figure\}).)*?\\label\{%s\}\s*\\end\{figure\}"
        cls.old = re.search(rx % "fig:app-attacks", old_app, re.S).group(0)
        cls.new = re.search(rx % "fig:attacks", section("eval"), re.S).group(0)

    def test_only_listed_changes(self):
        old = re.sub(r"\\definecolor\{app\w+\}\{HTML\}\{[0-9A-F]{6}\}\n", "", self.old)
        for a, b in GRID_RENAMES:
            with self.subTest(rename=a):
                self.assertIn(a, old)
            old = old.replace(a, b)
        self.assertEqual(self.new, old)

    def test_caption_addition_is_an_existing_claim(self):
        self.assertIn("FULL blocks or flags every scenario except A1b.\n", section("eval"))


# ---------------------------------------------------------------- AC 4: figure order and page fill
class TestFigureOrder(unittest.TestCase):
    PDFS = ("main.pdf", "main-named.pdf")

    def test_pointer_sentence_before_each_float_in_the_source(self):
        for label, (sec, _) in BODY_FIGURES.items():
            with self.subTest(label=label):
                text = section(sec)
                ref = text.find("Figure~\\ref{%s}" % label)
                self.assertGreaterEqual(ref, 0)
                self.assertLess(ref, text.find("\\label{%s}" % label))

    def test_each_figure_on_or_after_its_first_reference(self):
        for pdf in self.PDFS:
            pg = pages(BUILD / pdf)
            numbers = []
            for label, (_, cap) in BODY_FIGURES.items():
                with self.subTest(pdf=pdf, label=label):
                    num, fig_page = figure_number(pg, cap)
                    ref_page = first_reference_page(pg, num)
                    self.assertIsNotNone(ref_page, f"Figure {num} never referenced")
                    self.assertGreaterEqual(fig_page, ref_page,
                                            f"Fig. {num} on page {fig_page + 1}, first ref on {ref_page + 1}")
                    numbers.append(num)
            with self.subTest(pdf=pdf, order=numbers):
                self.assertEqual(numbers[0], 1, "teaser is not Figure 1")
                self.assertEqual(numbers, sorted(numbers))

    def test_no_body_page_less_than_thirty_percent_full(self):
        for pdf in self.PDFS:
            raw, lay = pages(BUILD / pdf), pages(BUILD / pdf, layout=True)
            self.assertEqual(len(raw), len(lay))
            ref = next(i for i, p in enumerate(raw) if "REFERENCES" in p)
            body = range(0, min(ref, len(raw) - 1))  # skip the reference pages and the last page
            counts = {i: sum(1 for ln in lay[i].splitlines() if ln.strip()) for i in body}
            self.assertGreaterEqual(len(counts), 8)
            full = max(counts.values())
            for i, n in counts.items():
                with self.subTest(pdf=pdf, page=i + 1):
                    self.assertGreaterEqual(n / full, MIN_PAGE_FILL, f"{n} of {full} lines")


if __name__ == "__main__":
    unittest.main()
