"""AX1 arXiv source package tests (stdlib only).

Builds the package once with scripts/build_arxiv.sh (slow: one Tectonic run).
Run: python -I tests/paper/test_arxiv.py -v
"""

import json
import os
import re
import shutil
import subprocess
import tarfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
BUILD = PAPER / "build"
STAGE = BUILD / "arxiv"
CHECK = BUILD / "arxiv-check"
TARBALL = BUILD / "tmcp-arxiv.tar.gz"
SCRIPT = ROOT / "scripts" / "build_arxiv.sh"
TECTONIC = Path("G:/pavii-ade/.cache/tectonic/tectonic.exe")
TMP_ROOT = Path("G:/pavii-ade/.cache/tmp")
TMP_BASE = TMP_ROOT / "papertests"
BUILD_TIMEOUT = 900

SECTIONS = [
    "intro", "background", "threat", "design", "ledger",
    "formal", "impl", "eval", "discussion", "conclusion",
]
# ADR-048: named-only appendix: the package carries the appendix section and every included figure
# ADR-050: paper-writing guide (teaser figure added)
FIGURES = ["handshake", "layers", "system", "teaser", "today-vs-tmcp"]
DATA = ["attacks", "equivocation", "ledger", "msg_overhead"]
EXPECTED_FILES = sorted(
    ["00README.json", "main.tex", "main.bbl", "refs.bib"]
    + [f"figures/{f}.pdf" for f in FIGURES]
    + [f"sections/{s}.tex" for s in SECTIONS + ["appendix"]]
    + [f"data/{d}.csv" for d in DATA]
)
EXPECTED_README = {
    "spec_version": 1,
    "process": {"compiler": "xelatex"},
    "texlive_version": 2025,
    "sources": [{"filename": "main.tex", "usage": "toplevel"}],
}
LEAK_PATTERNS = [
    ("windows drive path", re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]")),
    ("windows user dir", re.compile(r"\\Users\\", re.I)),
    ("pavii", re.compile(r"pavii", re.I)),
    ("hyperox", re.compile(r"hyperox", re.I)),
    ("h0x", re.compile(r"h0x", re.I)),
    ("herdr", re.compile(r"herdr", re.I)),
    ("claude-code", re.compile(r"claude-code", re.I)),
]
COMMENT_NOTE = re.compile(r"reviewer|\bADR\b|\bR1\b|\bR2\b", re.I)
PAGES_RE = re.compile(rb"Output written on .*?\((\d+) pages?")


def find_bash():
    for cand in (
        os.environ.get("BASH_EXE"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        shutil.which("bash"),
    ):
        if cand and Path(cand).exists():
            return cand
    return None


def script_env():
    env = dict(os.environ)
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    env["TMPDIR"] = env["TMP"] = env["TEMP"] = str(TMP_ROOT)
    return env


def strip_tex_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def tex_comments(text):
    out = []
    for line in text.splitlines():
        m = re.search(r"(?<!\\)%(.*)", line)
        if m:
            out.append(m.group(1))
    return out


def page_count(log):
    hits = PAGES_RE.findall(log.read_bytes())
    return int(hits[-1]) if hits else None


def staged_files():
    return sorted(p.relative_to(STAGE).as_posix() for p in STAGE.rglob("*") if p.is_file())


def staged_tex():
    return [STAGE / "main.tex"] + sorted((STAGE / "sections").glob("*.tex"))


class ArxivBuild(unittest.TestCase):
    """One real build of the package; all AC 1-8 checks read its outputs."""

    @classmethod
    def setUpClass(cls):
        if not TECTONIC.is_file():
            raise unittest.SkipTest(f"Tectonic missing at {TECTONIC}; arXiv build not testable")
        bash = find_bash()
        if not bash:
            raise unittest.SkipTest("bash not found")
        # AC1 edge: a stale stage/check must be wiped by the run.
        (STAGE / "sections").mkdir(parents=True, exist_ok=True)
        (STAGE / "STALE.txt").write_text("stale", encoding="utf-8")
        (STAGE / "sections" / "stale.tex").write_text("stale", encoding="utf-8")
        CHECK.mkdir(parents=True, exist_ok=True)
        (CHECK / "STALE.txt").write_text("stale", encoding="utf-8")
        cls.result = subprocess.run(
            [bash, str(SCRIPT)], cwd=str(ROOT), capture_output=True, text=True,
            errors="replace", timeout=BUILD_TIMEOUT, env=script_env(),
        )
        if cls.result.returncode != 0:
            raise AssertionError(
                f"build_arxiv.sh exit {cls.result.returncode}\n"
                f"stdout:\n{cls.result.stdout[-3000:]}\nstderr:\n{cls.result.stderr[-3000:]}"
            )

    # AC1
    def test_ac1_stage_recreated(self):
        self.assertFalse((STAGE / "STALE.txt").exists(), "stale stage file survived")
        self.assertFalse((STAGE / "sections" / "stale.tex").exists(), "stale section survived")
        self.assertFalse((CHECK / "STALE.txt").exists(), "stale check file survived")

    def test_ac1_products_in_check_dir(self):
        for name in ("main.pdf", "main.log", "main.bbl", "main.aux"):
            with self.subTest(name=name):
                self.assertTrue((CHECK / name).is_file(), f"{name} missing in arxiv-check")

    def test_ac1_no_products_in_stage(self):
        bad = [f for f in staged_files()
               if Path(f).suffix in {".aux", ".log", ".pdf", ".xdv", ".out", ".blg", ".bcf", ".toc"}
               and not (f.startswith("figures/") and f.endswith(".pdf"))]
        self.assertEqual(bad, [])

    # AC2
    def test_ac2_stage_exact_file_set(self):
        self.assertEqual(staged_files(), EXPECTED_FILES)

    def test_ac2_no_named_wrapper_readme_or_other_figures(self):
        files = staged_files()
        self.assertNotIn("main-named.tex", files)
        self.assertFalse([f for f in files if "README" in f and f != "00README.json"])
        self.assertEqual([f for f in files if f.startswith("figures/")], [f"figures/{f}.pdf" for f in FIGURES])

    def test_ac2_staged_copies_match_sources(self):
        pairs = [(f"sections/{s}.tex", PAPER / "sections" / f"{s}.tex") for s in SECTIONS + ["appendix"]]
        pairs += [(f"data/{d}.csv", PAPER / "data" / f"{d}.csv") for d in DATA]
        pairs += [("refs.bib", PAPER / "refs.bib")] + [(f"figures/{f}.pdf", PAPER / "figures" / f"{f}.pdf") for f in FIGURES]
        for rel, src in pairs:
            with self.subTest(rel=rel):
                self.assertEqual((STAGE / rel).read_bytes(), src.read_bytes())

    # AC3
    def test_ac3_main_is_named_prefix_plus_source(self):
        staged = (STAGE / "main.tex").read_bytes()
        self.assertEqual(staged, b"\\def\\named{}\n" + (PAPER / "main.tex").read_bytes())

    def test_ac3_inputs_resolve_inside_stage(self):
        text = strip_tex_comments((STAGE / "main.tex").read_text(encoding="utf-8"))
        inputs = re.findall(r"\\input\{([^}]+)\}", text)
        # ADR-048: named-only appendix
        self.assertEqual(sorted(inputs), sorted(f"sections/{s}" for s in SECTIONS + ["appendix"]))
        for rel in inputs:
            with self.subTest(rel=rel):
                p = STAGE / (rel if rel.endswith(".tex") else rel + ".tex")
                self.assertTrue(p.is_file(), f"{rel} not in stage")

    def test_ac3_graphics_and_tables_resolve_inside_stage(self):
        refs = []
        for f in staged_tex():
            text = strip_tex_comments(f.read_text(encoding="utf-8"))
            refs += re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", text)
            refs += re.findall(r"\\pgfplotstableread(?:\[[^\]]*\])?\{([^}]+)\}", text)
        self.assertTrue(refs, "no graphics/table references found")
        for rel in refs:
            with self.subTest(rel=rel):
                self.assertFalse(Path(rel).is_absolute() or ".." in Path(rel).parts or ":" in rel)
                cands = [STAGE / rel] + [STAGE / (rel + e) for e in (".pdf", ".png", ".jpg")]
                self.assertTrue(any(c.is_file() for c in cands), f"{rel} not in stage")

    # AC4
    def test_ac4_readme_json(self):
        data = json.loads((STAGE / "00README.json").read_text(encoding="utf-8"))
        self.assertEqual(data, EXPECTED_README)

    # AC5
    def test_ac5_bbl_name_and_nonempty(self):
        bbl = STAGE / "main.bbl"
        self.assertEqual(bbl.stem, (STAGE / "main.tex").stem)
        self.assertGreater(len(bbl.read_text(encoding="utf-8").strip()), 0)
        self.assertIn("\\begin{thebibliography}", bbl.read_text(encoding="utf-8"))

    def test_ac5_every_cite_has_bibitem(self):
        bbl = (STAGE / "main.bbl").read_text(encoding="utf-8")
        items = set(re.findall(r"\\bibitem(?:\[[^\]]*\])?\{([^}]+)\}", bbl))
        keys = set()
        for f in staged_tex():
            text = strip_tex_comments(f.read_text(encoding="utf-8"))
            for grp in re.findall(r"\\cite\w*\*?(?:\[[^\]]*\])*\{([^}]+)\}", text):
                keys.update(k.strip() for k in grp.split(",") if k.strip())
        self.assertTrue(keys, "no \\cite keys found")
        self.assertEqual(sorted(keys - items), [])

    # AC6
    def test_ac6_tarball_matches_stage(self):
        self.assertTrue(TARBALL.is_file())
        with tarfile.open(TARBALL, "r:gz") as tf:
            members = tf.getmembers()
        names = []
        for m in members:
            with self.subTest(member=m.name):
                self.assertFalse(m.name.startswith("/") or re.match(r"[A-Za-z]:", m.name), "absolute path")
                self.assertNotIn("..", Path(m.name).parts)
                parts = [p for p in m.name.split("/") if p not in ("", ".")]
                if parts:
                    self.assertNotIn(parts[0], ("arxiv", "paper", "build"), "leading folder")
            if m.isfile():
                names.append("/".join(p for p in m.name.split("/") if p not in ("", ".")))
        self.assertEqual(sorted(names), EXPECTED_FILES)

    def test_ac6_tarball_bytes_match_stage(self):
        with tarfile.open(TARBALL, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = "/".join(p for p in m.name.split("/") if p not in ("", "."))
                with self.subTest(rel=rel):
                    self.assertEqual(tf.extractfile(m).read(), (STAGE / rel).read_bytes())

    # AC7
    def test_ac7_page_count_equals_named_build(self):
        named_log = BUILD / "main-named.log"
        if not named_log.is_file():
            self.skipTest("paper/build/main-named.log not built (run scripts/build_paper.sh)")
        want = page_count(named_log)
        got = page_count(CHECK / "main.log")
        self.assertIsNotNone(want, "no page count in main-named.log")
        self.assertIsNotNone(got, "no page count in arxiv-check/main.log")
        self.assertEqual(got, want)

    def test_ac7_script_prints_page_count(self):
        self.assertRegex(self.result.stdout, r"Output written on .*\d+ pages?")

    def test_ac7_named_defined_before_documentclass(self):
        text = (STAGE / "main.tex").read_text(encoding="utf-8")
        d = text.find("\\def\\named{}")
        c = text.find("\\documentclass")
        self.assertGreaterEqual(d, 0)
        self.assertGreater(c, d)
        self.assertEqual(text.splitlines()[0], "\\def\\named{}")

    def test_ac7_named_author_in_check_pdf_not_anonymous(self):
        exe = shutil.which("pdftotext")
        if not exe:
            self.skipTest("pdftotext not found")
        r = subprocess.run([exe, "-layout", str(CHECK / "main.pdf"), "-"],
                           capture_output=True, text=True, errors="replace")
        self.assertNotIn("Anonymous Author", r.stdout)
        self.assertIn("Tadepalli Vijaya Krishna", r.stdout)

    # AC8
    def test_ac8_no_leaks_in_staged_text(self):
        for rel in staged_files():
            if rel.endswith(".pdf"):
                continue
            text = (STAGE / rel).read_text(encoding="utf-8", errors="replace")
            for label, pat in LEAK_PATTERNS:
                with self.subTest(file=rel, leak=label):
                    m = pat.search(text)
                    self.assertIsNone(m, f"{label} in {rel}: {m.group(0) if m else ''}")

    def test_ac8_no_leaks_in_handshake_pdf(self):
        data = (STAGE / "figures" / "handshake.pdf").read_bytes().decode("latin-1")
        for label, pat in LEAK_PATTERNS[2:] + [("drive path", re.compile(r"[A-Za-z]:[\\/](?:Users|pavii)", re.I))]:
            with self.subTest(leak=label):
                self.assertIsNone(pat.search(data), label)

    def test_ac8_no_review_notes_in_tex_comments(self):
        for f in staged_tex() + [STAGE / "main.bbl"]:
            for c in tex_comments(f.read_text(encoding="utf-8")):
                with self.subTest(file=f.name, comment=c[:60]):
                    self.assertIsNone(COMMENT_NOTE.search(c), c)


class ArxivFigureGuard(unittest.TestCase):
    """AC9 (ADR-048): a referenced figure that is missing fails; an unreferenced figure is not staged (isolated copy)."""

    def make_copy(self, name):
        bash = find_bash()
        if not bash:
            self.skipTest("bash not found")
        root = TMP_BASE / ("arxiv-" + name)
        if root.exists():
            shutil.rmtree(root)
        (root / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, root / "scripts" / "build_arxiv.sh")
        # Tectonic is stubbed to a missing exe so a guard failure cannot pass via a slow real build;
        # the assertion on the guard message separates the two exit-1 causes.
        (root / "scripts" / "env-paper.sh").write_text(
            f"export TEC={(root / 'no-tectonic.exe').as_posix()}\n", encoding="utf-8")
        shutil.copytree(PAPER, root / "paper", ignore=shutil.ignore_patterns("build", "smoke"))
        return bash, root

    def run_script(self, bash, root):
        return subprocess.run([bash, str(root / "scripts" / "build_arxiv.sh")], cwd=str(root),
                              capture_output=True, text=True, errors="replace", timeout=120,
                              env=script_env())

    def assert_rejected(self, r, root, fig):
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("missing figure", r.stderr)
        self.assertIn(fig, r.stderr)
        self.assertFalse((root / "paper" / "build" / "tmcp-arxiv.tar.gz").exists())
        self.assertFalse((root / "paper" / "build" / "arxiv").exists(), "stage built after rejection")

    def test_ac9_missing_figure_in_section_rejected(self):
        bash, root = self.make_copy("section")
        sec = root / "paper" / "sections" / "impl.tex"
        sec.write_text(sec.read_text(encoding="utf-8") + "\n\\includegraphics[width=\\linewidth]{figures/nonexistent.pdf}\n",
                       encoding="utf-8")
        self.assert_rejected(self.run_script(bash, root), root, "figures/nonexistent.pdf")

    def test_ac9_missing_figure_in_main_rejected(self):
        bash, root = self.make_copy("main")
        main = root / "paper" / "main.tex"
        main.write_text(main.read_text(encoding="utf-8").replace(
            "\\maketitle", "\\maketitle\n\\includegraphics{figures/nonexistent.pdf}", 1), encoding="utf-8")
        self.assert_rejected(self.run_script(bash, root), root, "figures/nonexistent.pdf")

    def test_ac9_lookalike_handshake_name_rejected(self):
        # Boundary: a name that only contains "handshake.pdf" is another, missing figure.
        bash, root = self.make_copy("lookalike")
        sec = root / "paper" / "sections" / "design.tex"
        sec.write_text(sec.read_text(encoding="utf-8") + "\n\\includegraphics{figures/old-handshake.pdf}\n",
                       encoding="utf-8")
        r = self.run_script(bash, root)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("missing figure", r.stderr)

    def test_ac9_referenced_figures_pass_guard_and_unreferenced_are_not_staged(self):
        # Other side of the limit: unmodified sources pass the guard (then fail at the stubbed Tectonic).
        bash, root = self.make_copy("clean")
        r = self.run_script(bash, root)
        self.assertNotIn("missing figure", r.stderr)
        self.assertTrue((root / "paper" / "build" / "arxiv" / "00README.json").is_file())
        staged = sorted(p.name for p in (root / "paper" / "build" / "arxiv" / "figures").iterdir())
        self.assertEqual(staged, [f"{f}.pdf" for f in FIGURES])
        self.assertTrue((root / "paper" / "figures" / "arch.pdf").is_file())  # present but unreferenced

    def test_ac9_real_sources_untouched(self):
        self.assertNotIn("figures/nonexistent.pdf", (PAPER / "sections" / "impl.tex").read_text(encoding="utf-8"))
        self.assertNotIn("figures/nonexistent.pdf", (PAPER / "main.tex").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
