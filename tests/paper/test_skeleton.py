"""W1 paper skeleton tests (stdlib only).

Run: python -I tests/paper/test_skeleton.py -v
"""

import csv
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
SECTIONS_DIR = PAPER / "sections"
MAIN = PAPER / "main.tex"
BIB = PAPER / "refs.bib"
BUILD_SCRIPT = ROOT / "scripts" / "build_paper.sh"
PLAIN_DIR = Path("G:/pavii-ade/.cache/papers/plain")
TMP_BASE = Path("G:/pavii-ade/.cache/tmp/papertests")

SECTIONS = [
    "intro", "background", "threat", "design", "ledger",
    "formal", "impl", "eval", "discussion", "conclusion",
]
AUTHOR_STRINGS = [
    "Tadepalli Vijaya Krishna",
    "Buckleson",
    "www.buckleson.com",
    "vijay@buckleson.com",
]
ARXIV_IDS = ["2601.17549", "2602.01129", "2603.22489", "2604.05969", "2604.07551"]
BUILD_TIMEOUT = 600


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


def strip_tex_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def parse_bib(text):
    """Return list of (type, key, {field: value}) with brace-aware values."""
    entries = []
    i = 0
    n = len(text)
    while True:
        m = re.compile(r"@(\w+)\s*\{\s*([^,\s]+)\s*,", re.S).search(text, i)
        if not m:
            break
        etype, key = m.group(1).lower(), m.group(2)
        j = m.end()
        depth = 1
        k = j
        while k < n and depth:
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
            k += 1
        body = text[j:k - 1]
        entries.append((etype, key, parse_fields(body)))
        i = k
    return entries


def parse_fields(body):
    fields = {}
    pos = 0
    fre = re.compile(r"\s*,?\s*(\w+)\s*=\s*", re.S)
    while pos < len(body):
        m = fre.match(body, pos)
        if not m:
            break
        name = m.group(1).lower()
        p = m.end()
        if p >= len(body):
            break
        if body[p] == "{":
            depth = 0
            q = p
            while q < len(body):
                if body[q] == "{":
                    depth += 1
                elif body[q] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                q += 1
            value = body[p + 1:q]
            pos = q + 1
        elif body[p] == '"':
            q = body.index('"', p + 1)
            value = body[p + 1:q]
            pos = q + 1
        else:
            m2 = re.match(r"[^,]*", body[p:])
            value = m2.group(0).strip()
            pos = p + m2.end()
        fields[name] = value.strip()
    return fields


def norm(s):
    s = s.replace("{", "").replace("}", "")
    s = re.sub(r"[\u2010-\u2015\ufffd]", "-", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip().lower()


def plain_title(arxiv_id, first_surname):
    """Title = header lines before the author line, skipping arXiv stamp / page numbers."""
    lines = (PLAIN_DIR / f"{arxiv_id}.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for line in lines[:15]:
        s = line.strip()
        if not s or re.match(r"^arXiv:\d{4}\.\d{4,5}", s) or s.isdigit():
            continue
        if first_surname.lower() in s.lower():
            break
        out.append(s)
    return " ".join(out)


def first_surname(author_field):
    first = author_field.split(" and ")[0].strip()
    if "," in first:
        return first.split(",")[0].strip()
    return first.split()[-1]


def run_build(root, timeout=BUILD_TIMEOUT):
    bash = find_bash()
    if bash is None:
        raise unittest.SkipTest("bash not found")
    return subprocess.run(
        [bash, str(Path(root) / "scripts" / "build_paper.sh")],
        cwd=str(root), capture_output=True, text=True, errors="replace", timeout=timeout,
    )


def make_copy(name):
    """Copy paper/ (without build/) and scripts/ into a temp root; return the root."""
    dest = TMP_BASE / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copytree(PAPER, dest / "paper", ignore=shutil.ignore_patterns("build"))
    shutil.copytree(ROOT / "scripts", dest / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def section_files_cited_keys():
    keys = set()
    for name in SECTIONS:
        p = SECTIONS_DIR / f"{name}.tex"
        if not p.exists():
            continue
        text = strip_tex_comments(p.read_text(encoding="utf-8"))
        for m in re.finditer(r"\\(?:no)?cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", text):
            for k in m.group(1).split(","):
                if k.strip():
                    keys.add(k.strip())
    return keys


class TestStructure(unittest.TestCase):
    def setUp(self):
        self.main = strip_tex_comments(MAIN.read_text(encoding="utf-8"))

    def test_ieeetran_conference_class(self):
        self.assertRegex(self.main, r"\\documentclass\[[^\]]*\bconference\b[^\]]*\]\{IEEEtran\}")

    def test_input_order_is_exactly_ten_sections(self):
        found = re.findall(r"\\input\{\s*sections/([^}]+?)(?:\.tex)?\s*\}", self.main)
        # ADR-048: named-only appendix
        self.assertEqual(found, SECTIONS + ["appendix"])

    def test_no_other_inputs_or_includes(self):
        others = re.findall(r"\\(?:input|include)\{([^}]*)\}", self.main)
        # ADR-048: named-only appendix (one extra input, inside the named conditional)
        self.assertEqual(len(others), len(SECTIONS) + 1, others)

    def test_each_section_has_one_section_and_its_label(self):
        for name in SECTIONS:
            with self.subTest(section=name):
                p = SECTIONS_DIR / f"{name}.tex"
                self.assertTrue(p.is_file(), f"missing {p}")
                text = strip_tex_comments(p.read_text(encoding="utf-8"))
                self.assertEqual(len(re.findall(r"\\section\*?\{", text)), 1)
                labels = re.findall(r"\\label\{sec:([^}]*)\}", text)
                self.assertIn(name, labels)

    def test_section_labels_unique_across_paper(self):
        all_labels = []
        for name in SECTIONS:
            text = strip_tex_comments((SECTIONS_DIR / f"{name}.tex").read_text(encoding="utf-8"))
            all_labels += re.findall(r"\\label\{(sec:[^}]*)\}", text)
        all_labels += re.findall(r"\\label\{(sec:[^}]*)\}", self.main)
        self.assertEqual(len(all_labels), len(set(all_labels)), all_labels)
        self.assertGreaterEqual(len(all_labels), 10)

    def test_author_block_verbatim(self):
        for s in AUTHOR_STRINGS:
            with self.subTest(s=s):
                self.assertIn(s, self.main)
        self.assertIn("\\IEEEauthorblockN{Tadepalli Vijaya Krishna}", self.main)
        m = re.search(r"\\IEEEauthorblockA\{(.*?)\}\}", self.main, re.S)
        self.assertIsNotNone(m)
        block = m.group(1)
        for s in AUTHOR_STRINGS[1:]:
            self.assertIn(s, block)


class TestBib(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = parse_bib(BIB.read_text(encoding="utf-8"))
        cls.by_key = {k: (t, f) for t, k, f in cls.entries}

    def test_bib_not_empty(self):
        self.assertGreater(len(self.entries), 0)

    def test_no_duplicate_keys(self):
        keys = [k for _, k, _ in self.entries]
        dups = sorted({k for k in keys if keys.count(k) > 1})
        self.assertEqual(dups, [])

    def test_cited_keys_exist(self):
        missing = sorted(section_files_cited_keys() - set(self.by_key))
        self.assertEqual(missing, [])

    def test_required_fields_per_type(self):
        type_extra = {
            "article": ["journal"],
            "inproceedings": ["booktitle"],
            "techreport": ["institution"],
        }
        for etype, key, f in self.entries:
            with self.subTest(key=key):
                self.assertTrue(f.get("title"), "title")
                self.assertTrue(f.get("author") or f.get("organization"), "author/organization")
                self.assertRegex(f.get("year", ""), r"^\d{4}$", "year")
                for extra in type_extra.get(etype, []):
                    self.assertTrue(f.get(extra), extra)
                if etype in ("misc", "online", "electronic"):
                    has_link = (
                        f.get("url") or f.get("doi") or f.get("eprint")
                        or "\\url{" in f.get("howpublished", "")
                    )
                    self.assertTrue(has_link, "online source needs url/doi/eprint")

    def test_required_references_present(self):
        text = BIB.read_text(encoding="utf-8")
        low = text.lower()
        for needle, label in [
            ("model context protocol specification", "MCP spec"),
            ("6962", "RFC 6962"),
            ("9162", "RFC 9162"),
            ("5869", "RFC 5869"),
            ("blanchet", "ProVerif (Blanchet)"),
            ("proverif", "ProVerif"),
            ("byzantine", "PBFT"),
            ("1807.04938", "Tendermint"),
            ("certificate transparency", "Certificate Transparency"),
            ("sigstore", "Sigstore"),
            ("ste100", "ASD-STE100"),
        ]:
            with self.subTest(ref=label):
                self.assertIn(needle, low)
        # CT as its own entry besides the RFCs
        ct = [k for t, k, f in self.entries
              if "certificate transparency" in norm(f.get("title", "")) and t != "techreport"]
        self.assertTrue(ct, "Certificate Transparency non-RFC entry")
        self.assertTrue([k for t, k, f in self.entries if f.get("author", "").find("Blanchet") >= 0])

    def test_arxiv_entries(self):
        by_eprint = {f.get("eprint"): (k, f) for _, k, f in self.entries if f.get("eprint")}
        for aid in ARXIV_IDS:
            with self.subTest(arxiv=aid):
                self.assertIn(aid, by_eprint)
                key, f = by_eprint[aid]
                self.assertEqual(f.get("archiveprefix", "").lower(), "arxiv")
                surname = first_surname(f["author"])
                plain = (PLAIN_DIR / f"{aid}.txt").read_text(encoding="utf-8", errors="replace")
                head = "\n".join(plain.splitlines()[:15]).lower()
                self.assertIn(surname.lower(), head, "first author surname")
                self.assertEqual(norm(f["title"]), norm(plain_title(aid, surname)))
                self.assertIn(f"arXiv:{aid}", plain)

    def test_list_todo_verify_notes(self):
        todos = [(k, f["note"]) for _, k, f in self.entries
                 if "todo verify" in f.get("note", "").lower()]
        sys.stderr.write("\n  TODO-verify bib entries:\n")
        for k, note in todos:
            sys.stderr.write(f"    {k}: {note}\n")


class TestBuild(unittest.TestCase):
    def test_build_succeeds_and_writes_pdf(self):
        r = run_build(ROOT)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        pdf = PAPER / "build" / "main.pdf"
        self.assertTrue(pdf.is_file())
        self.assertEqual(pdf.read_bytes()[:4], b"%PDF")

    def test_build_fails_on_undefined_control_sequence(self):
        root = make_copy("undefined-cs")
        main = root / "paper" / "main.tex"
        text = main.read_text(encoding="utf-8")
        main.write_text(text.replace("\\maketitle", "\\maketitle\n\\undefinedmacroxyz", 1), encoding="utf-8")
        self.assertIn("\\undefinedmacroxyz", main.read_text(encoding="utf-8"))
        r = run_build(root)
        self.assertNotEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])

    def test_build_in_path_with_spaces(self):
        root = make_copy("dir with spaces/paper copy")
        r = run_build(root)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        pdf = root / "paper" / "build" / "main.pdf"
        self.assertTrue(pdf.is_file())
        self.assertEqual(pdf.read_bytes()[:4], b"%PDF")


ACK_TEXT = (
    "The authors used Anthropic Claude (Opus, Sonnet and Haiku models) as AI assistants. "
    "The AI drafted text in all sections, produced the figures and the table and plot code, "
    "and wrote most of the Rust implementation, the ProVerif models and the evaluation scripts. "
    "The authors directed the work, reviewed every section, checked each cited source and "
    "each reported number against the data, and take full responsibility for the content."
)


def pdf_text(name, layout=True):
    exe = shutil.which("pdftotext")
    if exe is None:
        raise unittest.SkipTest("pdftotext not found")
    pdf = PAPER / "build" / name
    if not pdf.is_file():
        raise unittest.SkipTest(f"{name} not built")
    r = subprocess.run([exe, *(["-layout"] if layout else []), str(pdf), "-"], capture_output=True, text=True, errors="replace")
    return r.stdout


class TestAnonymity(unittest.TestCase):
    def test_acknowledgment_text_exact(self):
        main = MAIN.read_text(encoding="utf-8")
        self.assertIn(r"\section*{Acknowledgment}" + chr(10) + ACK_TEXT + chr(10), main)

    def test_named_wrapper(self):
        named = (PAPER / "main-named.tex").read_text(encoding="utf-8")
        self.assertEqual(named, r"\def\named{}" + chr(10) + r"\input{main}" + chr(10))

    def test_anonymous_pdf_has_no_author_strings(self):
        text = " ".join(pdf_text("main.pdf").split()).lower()
        if not text:
            self.skipTest("main.pdf not built")
        for s in AUTHOR_STRINGS + ["buckleson.com", "vijay"]:
            with self.subTest(s=s):
                self.assertNotIn(s.lower(), text)
        self.assertIn("anonymous author(s)", text)
        self.assertIn("full responsibility", text)

    def test_named_pdf_has_author_strings(self):
        text = " ".join(pdf_text("main-named.pdf").split())
        if not text:
            self.skipTest("main-named.pdf not built")
        for s in AUTHOR_STRINGS:
            with self.subTest(s=s):
                self.assertIn(s, text)
        self.assertIn("full responsibility", text)


REPO_URL = "https://github.com/vjk7989/TMCP-Tiered-Secure-MCP"
IDENTIFYING = AUTHOR_STRINGS +["buckleson", "vjk7989", "vijay", "Tadepalli"]
ARCH_ADR = ROOT / "architecture-record-document.md"


def adr_041_quote():
    text = ARCH_ADR.read_text(encoding="utf-8")
    # ADR-044 amends ADR-041 (user-approved wording, 2026-12-06): it holds the current text
    m = re.search(r"^## ADR-044:.*?(?=^## ADR-|\Z)", text, re.S | re.M)
    if not m:
        raise AssertionError("ADR-044 missing")
    q = re.search(r'only this text: "(.*?)"\s*$', m.group(0), re.M)
    if not q:
        raise AssertionError("ADR-044 has no quoted text")
    return q.group(1)


def anonymous_source(main):
    """main.tex as the anonymous build sees it: drop every \\ifdefined\\named ... \\else part."""
    return re.sub(r"\\ifdefined\\named.*?\\else", "", main, flags=re.S)


class TestR1P8Review(unittest.TestCase):
    """R1-P8 review (diff + AC only): nothing identifying reaches the anonymous build from
    the sources; acknowledgment = ADR-041 verbatim; PDF metadata; keyword; script exits."""

    @classmethod
    def setUpClass(cls):
        cls.raw = MAIN.read_text(encoding="utf-8")
        cls.main = strip_tex_comments(cls.raw)
        cls.anon = anonymous_source(cls.main)

    def test_one_named_block_with_an_anonymous_else(self):
        # ADR-048: named-only appendix: the author block plus one appendix conditional
        self.assertEqual(len(re.findall(r"\\ifdefined\\named\b", self.main)), 2)
        self.assertIn("\\ifdefined\\named\\input{sections/appendix}\\fi\n", self.main)
        m = re.search(r"\\ifdefined\\named(.*?)\\else(.*?)\\fi", self.main, re.S)
        self.assertIsNotNone(m)
        self.assertIn(r"\author{", m.group(1))
        self.assertIn(r"\author{\IEEEauthorblockN{Anonymous Author(s)}}", m.group(2))
        self.assertEqual(len(re.findall(r"\\author\{", self.main)), 2)

    def test_identifying_strings_only_inside_the_named_block(self):
        for s in IDENTIFYING:
            with self.subTest(s=s):
                self.assertNotIn(s.lower(), self.anon.lower())

    def test_identifying_strings_not_in_comments_either(self):
        # comments do not reach the PDF, but the source may be uploaded; keep them clean
        comments = "\n".join(re.findall(r"(?<!\\)%(.*)", self.raw))
        for s in IDENTIFYING:
            self.assertNotIn(s.lower(), comments.lower())

    def test_no_thanks_anywhere(self):
        for p in [MAIN] + sorted(SECTIONS_DIR.glob("*.tex")):
            with self.subTest(p=p.name):
                self.assertNotRegex(strip_tex_comments(p.read_text(encoding="utf-8")), r"\\thanks\b")

    def test_sections_bib_data_figures_have_no_identifying_strings(self):
        # appendix.tex is named-only (see test_named_appendix_carries_the_repository_link)
        files = [p for p in sorted(SECTIONS_DIR.glob("*.tex")) if p.name != "appendix.tex"] + [BIB]
        files += sorted((PAPER / "data").glob("*")) + sorted((PAPER / "figures").glob("*"))
        self.assertGreater(len(files), len(SECTIONS))
        for p in files:
            if not p.is_file():
                continue
            body = p.read_bytes().decode("latin-1").lower()
            for s in IDENTIFYING:
                with self.subTest(p=p.name, s=s):
                    self.assertNotIn(s.lower(), body)

    def test_no_repository_link_in_paper_sources(self):
        for p in sorted(SECTIONS_DIR.glob("*.tex")) + [MAIN, BIB]:
            if p.name == "appendix.tex":
                continue
            body = strip_tex_comments(p.read_text(encoding="utf-8"))
            with self.subTest(p=p.name):
                self.assertNotRegex(body, r"(?i)github\.com/(vjk7989|[^/}]*tmcp)")

    def test_named_appendix_carries_the_repository_link(self):
        # the only source file with the link; main.tex reaches it only through the named conditional
        body = strip_tex_comments((SECTIONS_DIR / "appendix.tex").read_text(encoding="utf-8"))
        self.assertEqual(body.count(REPO_URL), 1)
        self.assertEqual(len(re.findall(r"github\.com", body)), 1)
        for s in IDENTIFYING:
            if s != "vjk7989":
                self.assertNotIn(s.lower(), body.lower())
        self.assertIn("\\ifdefined\\named\\input{sections/appendix}\\fi\n", self.main)

    def test_named_pdf_has_the_repository_link_and_anonymous_pdf_has_none(self):
        # ADR-050: paper-writing guide. A two-column line break can split the URL in -layout mode.
        named = "".join(pdf_text("main-named.pdf", layout=False).split())
        anon = "".join(pdf_text("main.pdf").split()).lower()
        if not named or not anon:
            self.skipTest("PDFs not built")
        self.assertIn(REPO_URL, named)
        self.assertNotIn("github.com/vjk7989", anon)

    def test_pdf_metadata_author_empty_and_title_matches(self):
        m = re.search(r"\\hypersetup\{(.*?)\}\s*$", self.main, re.M)
        self.assertIsNotNone(m)
        self.assertRegex(m.group(1), r"pdfauthor=\{\}")
        title = re.search(r"\\title\{(.*?)\}\s*$", self.main, re.M).group(1)
        pt = re.search(r"pdftitle=\{(.*?)\}", m.group(1)).group(1)
        self.assertEqual(pt, title)
        self.assertNotRegex(self.main, r"pdfusetitle|pdfauthor=\{[^}]")
        # hypersetup after hyperref, before the document
        self.assertLess(self.main.index(r"\usepackage[hidelinks]{hyperref}"), m.start())
        self.assertLess(m.start(), self.main.index(r"\begin{document}"))

    def test_acknowledgment_equals_adr_041_verbatim(self):
        q = adr_041_quote()
        self.assertEqual(q, ACK_TEXT)
        self.assertEqual(self.main.count(q), 1)
        self.assertEqual(len(re.findall(r"\\section\*\{Acknowledgment\}", self.main)), 1)
        self.assertNotRegex(self.main, r"\\section\{Acknowledg")

    def test_acknowledgment_is_in_both_variants_and_has_no_names(self):
        self.assertIn(ACK_TEXT, self.anon)
        named = (PAPER / "main-named.tex").read_text(encoding="utf-8")
        self.assertIn(r"\input{main}", named)
        for s in IDENTIFYING:
            self.assertNotIn(s.lower(), ACK_TEXT.lower())
        self.assertNotRegex(ACK_TEXT, r"(?i)fund|grant|support(ed)? by")

    def test_acknowledgment_after_conclusion_before_bibliography(self):
        i_c = self.main.index(r"\input{sections/conclusion}")
        i_a = self.main.index(r"\section*{Acknowledgment}")
        i_b = self.main.index(r"\bibliography{refs}")
        self.assertLess(i_c, i_a)
        self.assertLess(i_a, i_b)

    def test_keyword_matches_reframing(self):
        kw = re.search(r"\\begin\{IEEEkeywords\}(.*?)\\end\{IEEEkeywords\}", self.main, re.S).group(1)
        self.assertIn("quorum-signed ledger", kw)
        self.assertNotIn("permissioned blockchain", kw)

    def test_title_term_matches_keyword_term(self):
        # ADR-040 renames the anchor a quorum-signed log; the title (and pdftitle) still says
        # "Permissioned Ledger" while the keyword says "quorum-signed ledger".
        title = re.search(r"\\title\{(.*?)\}\s*$", self.main, re.M).group(1)
        self.assertNotIn("Permissioned Ledger", title)

    def test_anonymous_source_helper_edges(self):
        self.assertEqual(anonymous_source(""), "")
        self.assertEqual(anonymous_source("a\\ifdefined\\named X\\else Y\\fi"), "a Y\\fi")


STUB_TEC = """#!/usr/bin/env bash
# fake tectonic: -X compile paper/<m>.tex ... ; writes paper/build/<m>.log
src="$3"; m="$(basename "$src" .tex)"
echo "$m" >> paper/build/calls.txt
if [ "${STUB_FAIL:-}" = "$m" ]; then exit 3; fi
echo "Output written on paper/build/$m.pdf (9 pages)." > "paper/build/$m.log"
exit 0
"""


class TestPaperScriptExitCodes(unittest.TestCase):
    """scripts/build_paper.sh with a stub compiler (no TeX run): order, pages, exit codes."""

    def run_stub(self, name, fail=None):
        bash = find_bash()
        if bash is None:
            self.skipTest("bash not found")
        root = TMP_BASE / ("stub-" + name)
        if root.exists():
            shutil.rmtree(root)
        (root / "scripts").mkdir(parents=True)
        (root / "paper").mkdir()
        shutil.copy(ROOT / "scripts" / "build_paper.sh", root / "scripts" / "build_paper.sh")
        tec = root / "tec.sh"
        tec.write_bytes(STUB_TEC.encode())
        (root / "scripts" / "env-paper.sh").write_bytes(f'export TEC="{tec.as_posix()}"\n'.encode())
        env = dict(os.environ)
        env.pop("STUB_FAIL", None)
        if fail:
            env["STUB_FAIL"] = fail
        r = subprocess.run([bash, str(root / "scripts" / "build_paper.sh")], cwd=str(root),
                           capture_output=True, text=True, errors="replace", timeout=60, env=env)
        calls_f = root / "paper" / "build" / "calls.txt"
        calls = calls_f.read_text().split() if calls_f.is_file() else []
        return r, calls

    def test_both_compile_in_order_and_print_two_page_lines(self):
        r, calls = self.run_stub("ok")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(calls, ["main", "main-named"])
        self.assertEqual(len(re.findall(r"Output written on .*9 pages", r.stdout)), 2, r.stdout)

    def test_anonymous_failure_stops_before_named(self):
        r, calls = self.run_stub("fail-main", fail="main")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(calls, ["main"])

    def test_named_failure_is_an_error(self):
        r, calls = self.run_stub("fail-named", fail="main-named")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(calls, ["main", "main-named"])


def abstract_text():
    m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", strip_tex_comments(MAIN.read_text(encoding="utf-8")), re.S)
    return m.group(1).strip()


class TestAbstract(unittest.TestCase):
    """The abstract has at most 200 words and every number matches its source."""

    @classmethod
    def setUpClass(cls):
        cls.raw = abstract_text()
        cls.plain = re.sub(r"\$[^$]*\$", "X", cls.raw).replace(chr(92) + ",", " ")

    def test_at_most_200_words_and_not_the_placeholder(self):
        self.assertNotIn("placeholder", self.raw.lower())
        n = len(self.plain.split())
        self.assertTrue(0 < n <= 200, n)

    def test_sentences_have_at_most_25_words(self):
        for s in re.split(r"(?<=[a-z0-9)])\.\s", self.plain):
            with self.subTest(s=s[:40]):
                self.assertLessEqual(len(s.split()), 25)

    def test_latency_numbers_equal_ledger_csv(self):
        rows = {(r["system"], r["n"], r["batch"]): r
                for r in csv.DictReader((PAPER / "data" / "ledger.csv").read_text(encoding="utf-8").splitlines())}
        led = rows[("ledger", "4", "1")]["p50_us"]
        log = rows[("translog", "1", "1")]["p50_us"]
        self.assertRegex(self.raw, r"takes %s" % re.escape(led) + r"\\,")
        self.assertRegex(self.raw, r"takes %s" % re.escape(log) + r"\\,")

    def test_query_count_equals_proverif_files(self):
        n = sum(len(re.findall(r"^query", (ROOT / "proofs" / f).read_text(encoding="utf-8"), re.M))
                for f in ("lite.pv", "full.pv", "revocation.pv"))
        self.assertEqual(n, 22)
        self.assertRegex(self.raw, r"all %d queries" % n)

    def test_mutant_count_equals_counted_files(self):
        n = len([p for p in (ROOT / "proofs" / "mutants").glob("*.pv") if not p.name.startswith("vacuous_")])
        self.assertEqual(n, 41)
        self.assertRegex(self.raw, r"Each of %d targeted mutants" % n)

    def test_terms(self):
        self.assertIn("quorum-signed", self.raw)
        self.assertNotRegex(self.raw, r"(?i)blockchain|permissioned")


if __name__ == "__main__":
    unittest.main()
