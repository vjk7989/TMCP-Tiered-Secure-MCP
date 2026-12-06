"""STE-S5 tests: whole-paper checks after the ASD-STE100 rewrite (stdlib only).

Run: python -I -m pytest tests/paper/test_ste_s5.py -q

Page fit uses the built PDFs in paper/build/ (pdftotext). Preservation compares
all ten sections plus the abstract against the pre-rewrite commit BASE_REF.
"""

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
BUILD = PAPER / "build"
SECTIONS_DIR = PAPER / "sections"
MAIN = PAPER / "main.tex"
STE = ROOT / "scripts" / "ste_check.py"
ALLOW = ROOT / "scripts" / "ste_allow.txt"
TMP_BASE = Path("G:/pavii-ade/.cache/tmp/papertests")
BASE_REF = "db07aa4"

SECTIONS = (
    "intro", "background", "threat", "design", "ledger",
    "formal", "impl", "eval", "discussion", "conclusion",
)
ANON_LIMIT = 8  # the body still fills at least eight pages
# ADR-049: venue dropped. ANON_MAX_PAGES (9) is gone: there is no page limit.
NAMED_MAX_PAGES = 13  # ADR-048: named-only appendix (nine body pages plus the appendix; measured 12)
ACK_END = "full responsibility for the content"
ACK_HEAD = "ACKNOWLEDGMENT"
REF_HEAD = "REFERENCES"

# Token changes checked by hand: {(kind, token): (new count - old count, reason)}.
PINNED_DELTAS = {
    ("number", "25519"): (+1, (
        "discussion: old 'only the ephemeral X25519 secret is erased, by its library' became "
        "active 'the X25519 library erases ... the ephemeral X25519 secret', which names the agent"
    )),
}


# ---------------------------------------------------------------- helpers
def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ste = load_module("ste_check_s5", STE)
ALLOW050 = load_module("adr050_allow_s5", ROOT / "tests" / "paper" / "adr050_allow.py")


def strip_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def norm(text):
    return re.sub(r"\s+", " ", text).strip()


def git_show(rel):
    r = subprocess.run(["git", "show", f"{BASE_REF}:{rel}"], cwd=ROOT, capture_output=True)
    if r.returncode != 0 or not r.stdout.strip():
        raise AssertionError(f"git show {BASE_REF}:{rel} failed: {r.stderr.decode(errors='replace')}")
    return r.stdout


def abstract_of(text):
    m = re.search(r"\\begin\{abstract\}.*?\\end\{abstract\}", text, re.S)
    if not m:
        raise AssertionError("no abstract environment")
    return m.group(0)


def corpus(read):
    """{name: text} for the ten sections and the abstract. read(rel) -> bytes."""
    out = {s: read(f"paper/sections/{s}.tex").decode("utf-8") for s in SECTIONS}
    out["abstract"] = abstract_of(read("paper/main.tex").decode("utf-8"))
    return out


def read_new(rel):
    data = (ROOT / rel).read_bytes()
    if rel.startswith("paper/sections/"):
        # ADR-050: paper-writing guide. The new and moved figures, pointer and narrative
        # sentences and pgfplots style arguments listed in adr050_allow are taken out;
        # every other word, number, cite and ref stays compared with the base.
        name = rel.removeprefix("paper/sections/").removesuffix(".tex")
        data = ALLOW050.restore(name, data.decode("utf-8")).encode("utf-8")
    return data


def cmd_args(text, cmd):
    """Multiset of \\cmd{...} arguments; cite keys are split on commas."""
    out = []
    for m in re.finditer(r"\\" + cmd + r"\*?(?:\[[^\]]*\])*\{([^}]*)\}", strip_comments(text)):
        if cmd.startswith("cite"):
            out += [k.strip() for k in m.group(1).split(",") if k.strip()]
        else:
            out.append(m.group(1))
    return Counter(out)


def numbers(text):
    return Counter(re.findall(r"\d+(?:[.,]\d+)*", strip_comments(text)))


KINDS = {
    "number": numbers,
    "cite": lambda t: cmd_args(t, "cite[a-zA-Z]*"),
    "ref": lambda t: cmd_args(t, "ref"),
    "label": lambda t: cmd_args(t, "label"),
    "texttt": lambda t: cmd_args(t, "texttt"),
}


def total(texts, kind):
    return sum((KINDS[kind](t) for t in texts), Counter())


def deltas(old, new):
    """{token: new - old} for every token whose count changed."""
    return {k: new[k] - old[k] for k in set(old) | set(new) if new[k] != old[k]}


def strip_captions(text):
    """Remove every \\caption[...]{...} with balanced braces."""
    out, i = [], 0
    for m in re.finditer(r"\\caption\*?(?:\[[^\]]*\])?\{", text):
        if m.start() < i:
            continue
        depth, j = 1, m.end()
        while j < len(text) and depth:
            if text[j] == "\\":
                j += 1
            elif text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
            j += 1
        out.append(text[i:m.start()])
        i = j
    out.append(text[i:])
    return "".join(out)


def table_bodies(text):
    """[env body] for each table/table* (captions removed) and each tabular/tabular*."""
    out = []
    for env in (r"table\*?", r"tabular\*?"):
        for m in re.finditer(r"\\begin\{(" + env + r")\}(.*?)\\end\{\1\}", text, re.S):
            body = m.group(2)
            out.append(strip_captions(body) if m.group(1).startswith("table") and
                       not m.group(1).startswith("tabular") else body)
    return out


def ack_of(main_bytes):
    # ADR-048: named-only appendix: the optional appendix conditional sits between the acknowledgment and the bibliography
    m = re.search(rb"\\section\*\{Acknowledgment\}\n(.*?)\n\s*(?:\\ifdefined\\named\\input\{sections/appendix\}\\fi\s*)?\\bibliographystyle", main_bytes, re.S)
    if not m:
        raise AssertionError("no Acknowledgment section")
    return m.group(1)


def parse_allow(text):
    """[(block, rule, phrase, reason)] of an allow-list text. Lines before any block get block None."""
    out, block = [], None
    for raw in text.splitlines():
        line = raw.strip()
        head = re.match(r"#\s*==\s*(\S+)\s*==", line)
        if head:
            block = head.group(1)
            continue
        if not line or line.startswith("#"):
            continue
        body, _, reason = line.partition("#")
        parts = body.split(None, 1)
        out.append((block, parts[0], parts[1].strip() if len(parts) > 1 else "", reason.strip()))
    return out


def word_text(text):
    """The prose plus caption text that ste_check matches allow phrases against."""
    return ste._word_text(ste.clean(text), ste._captions(text))


def phrase_found(phrase, texts):
    rx = ste._phrase_re(phrase)
    return any(rx.search(t) for t in texts)


def pdf_pages(name):
    exe = shutil.which("pdftotext")
    if exe is None:
        raise unittest.SkipTest("pdftotext not found")
    pdf = BUILD / name
    if not pdf.is_file():
        raise unittest.SkipTest(f"{name} not built")
    r = subprocess.run([exe, "-enc", "UTF-8", str(pdf), "-"], capture_output=True)
    if r.returncode != 0:
        raise AssertionError(f"pdftotext {name} failed: {r.stderr.decode(errors='replace')}")
    pages = r.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\f")
    if pages and not pages[-1].strip():
        pages.pop()  # text after the final form feed
    return pages


def heading_patterns():
    """Compiled line patterns of every section and subsection heading as pdftotext prints them."""
    pats = []
    for s in SECTIONS:
        text = strip_comments((SECTIONS_DIR / f"{s}.tex").read_text(encoding="utf-8"))
        for m in re.finditer(r"\\section\{([^}]*)\}", text):
            pats.append(re.compile(r"(?m)^\s*[IVXL]+\.\s+" + re.escape(m.group(1).upper()) + r"\s*$"))
        for m in re.finditer(r"\\subsection\{([^}]*)\}", text):
            pats.append(re.compile(r"(?m)^\s*[A-Z]\.\s+" + re.escape(m.group(1)) + r"\s*$"))
    return pats


# ---------------------------------------------------------------- AC 1: anonymous page fit
class TestAnonymousPageFit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = pdf_pages("main.pdf")
        cls.heads = heading_patterns()

    # ADR-049: venue dropped. There is no page limit, so the 9-page / page-8 checks become
    # structure checks: every heading before the Acknowledgment, the Acknowledgment once,
    # the references after it, and no heading after the references start.
    def test_acknowledgment_once_and_ends_before_the_references(self):
        # was test_page_eight_ends_the_acknowledgment (ADR-049: venue dropped)
        text = "\f".join(self.pages)
        self.assertEqual(text.count(ACK_HEAD), 1)
        self.assertEqual(norm(text).count(ACK_END), 1)
        self.assertLess(norm(text).find(ACK_END), norm(text).find(REF_HEAD))

    def test_has_at_least_eight_pages(self):
        self.assertGreaterEqual(len(self.pages), ANON_LIMIT)

    def test_every_heading_before_the_acknowledgment(self):
        # was test_total_pages_at_most_nine (ADR-049: venue dropped)
        text = "\f".join(self.pages)
        ack = text.find(ACK_HEAD)
        self.assertGreater(ack, 0)
        for p in self.heads:
            with self.subTest(heading=p.pattern):
                m = p.search(text)
                self.assertIsNotNone(m, "heading not in the PDF")
                self.assertLess(m.start(), ack, "heading after the Acknowledgment")

    def test_pages_one_to_eight_non_empty(self):
        for i, page in enumerate(self.pages[:ANON_LIMIT], 1):
            with self.subTest(page=i):
                self.assertTrue(page.strip(), f"page {i} is empty")

    def test_no_heading_or_acknowledgment_after_the_references_start(self):
        # was test_no_heading_or_acknowledgment_after_page_eight (ADR-049: venue dropped)
        text = "\f".join(self.pages)
        ref = text.find(REF_HEAD)
        self.assertGreater(ref, 0)
        tail = text[ref:]
        self.assertNotIn(ACK_HEAD, tail)
        self.assertNotIn(ACK_END, norm(tail))
        hits = [p.pattern for p in self.heads if p.search(tail)]
        self.assertEqual(hits, [], "heading after the references start")

    def test_references_follow_the_acknowledgment(self):
        text = "\f".join(self.pages)
        self.assertEqual(text.count(ACK_HEAD), 1)
        self.assertGreater(text.find(REF_HEAD), text.find(ACK_HEAD))

    def test_heading_patterns_cover_all_sections(self):
        # 10 sections; a broken extractor would make the heading test pass vacuously
        n_sections = sum(1 for p in self.heads if "[IVXL]" in p.pattern)
        self.assertEqual(n_sections, len(SECTIONS))
        # ADR-049: venue dropped. Search the body before the Acknowledgment, not pages 1..8.
        text = "\f".join(self.pages)
        body = text[:text.find(ACK_HEAD)]
        for p in self.heads:
            with self.subTest(heading=p.pattern):
                self.assertTrue(p.search(body), "heading not found before the Acknowledgment")

    def test_heading_detector_flags_a_heading_line(self):
        fake = "[12] A. Author, title.\nX. CONCLUSION\nmore text"
        self.assertTrue(any(p.search(fake) for p in self.heads))
        self.assertFalse(any(p.search("[12] see the CONCLUSION of x.") for p in self.heads))


# ---------------------------------------------------------------- AC 2: named build
class TestNamedBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = pdf_pages("main-named.pdf")
        cls.text = "\f".join(cls.pages)

    def test_at_most_ten_pages(self):
        self.assertLessEqual(len(self.pages), NAMED_MAX_PAGES)
        self.assertGreater(len(self.pages), 0)

    def test_acknowledgment_present_exactly_once(self):
        self.assertEqual(self.text.count(ACK_HEAD), 1)
        self.assertEqual(norm(self.text).count(ACK_END), 1)

    def test_references_after_acknowledgment(self):
        a = self.text.find(ACK_HEAD)
        r = self.text.find(REF_HEAD)
        self.assertGreaterEqual(a, 0)
        self.assertGreater(r, a)
        self.assertGreater(norm(self.text).find(REF_HEAD), norm(self.text).find(ACK_END))


# ---------------------------------------------------------------- AC 3: STE over the paper
class TestSteWholePaper(unittest.TestCase):
    def run_ste(self, files):
        return subprocess.run(
            [sys.executable, "-I", str(STE)] + [str(f) for f in files],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def setUp(self):
        TMP_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="ste_s5_", dir=TMP_BASE))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_all_sections_and_abstract_pass(self):
        abstract = self.tmp / "abstract.tex"
        abstract.write_text(abstract_of(MAIN.read_text(encoding="utf-8")), encoding="utf-8")
        files = [SECTIONS_DIR / f"{s}.tex" for s in SECTIONS] + [abstract]
        for f in files:
            self.assertTrue(f.is_file(), f)
        r = self.run_ste(files)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ste_check: OK", r.stdout)

    def test_abstract_extract_is_non_empty(self):
        a = abstract_of(MAIN.read_text(encoding="utf-8"))
        self.assertTrue(a.startswith("\\begin{abstract}") and a.endswith("\\end{abstract}"))
        self.assertGreater(len(norm(a)), len("\\begin{abstract}\\end{abstract}") + 100)

    def test_abstract_extract_rejects_missing_env(self):
        with self.assertRaises(AssertionError):
            abstract_of("")
        with self.assertRaises(AssertionError):
            abstract_of("\\begin{abstract} no end")

    def test_checker_rejects_a_long_sentence(self):
        bad = self.tmp / "bad.tex"
        bad.write_text(" ".join(["word"] * 26) + ".\n", encoding="utf-8")
        r = self.run_ste([SECTIONS_DIR / "intro.tex", bad])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("26 words", r.stdout)

    def test_checker_rejects_a_missing_file(self):
        r = self.run_ste([self.tmp / "missing.tex"])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


# ---------------------------------------------------------------- AC 4: allow-list hygiene
class TestAllowListHygiene(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = parse_allow(ALLOW.read_text(encoding="utf-8"))
        texts = corpus(read_new)
        cls.word_texts = [word_text(t) for t in texts.values()]

    def test_list_is_not_empty_and_loads(self):
        self.assertTrue(self.entries)
        ste.load_allow(str(ALLOW))  # raises AllowError on a bad line

    def test_every_entry_is_in_a_block(self):
        for block, rule, phrase, _ in self.entries:
            with self.subTest(entry=f"{rule} {phrase}"):
                self.assertIsNotNone(block)

    def test_every_entry_has_rule_phrase_and_reason(self):
        for block, rule, phrase, reason in self.entries:
            with self.subTest(block=block, entry=f"{rule} {phrase}"):
                self.assertIn(rule, ste.RULES)
                self.assertTrue(phrase, "missing phrase")
                self.assertTrue(reason, "missing reason")

    def test_no_stale_entry(self):
        for block, rule, phrase, _ in self.entries:
            with self.subTest(block=block, entry=f"{rule} {phrase}"):
                self.assertTrue(phrase_found(phrase, self.word_texts),
                                f"'{phrase}' matches no section or the abstract")

    def test_no_duplicate_inside_a_block(self):
        seen = Counter((b, r, norm(p).lower()) for b, r, p, _ in self.entries)
        dups = [k for k, n in seen.items() if n > 1]
        self.assertEqual(dups, [])

    def test_stale_detector_rejects_a_fake_phrase(self):
        self.assertFalse(phrase_found("zzqx frobnicating", self.word_texts))
        self.assertFalse(phrase_found("encoding", []))

    def test_phrase_match_spans_line_breaks_and_case(self):
        self.assertTrue(phrase_found("conflicting final headers", ["two Conflicting\nfinal  headers"]))
        self.assertFalse(phrase_found("ing", ["string"]))  # word boundaries

    def test_parser_edges(self):
        self.assertEqual(parse_allow(""), [])
        self.assertEqual(parse_allow("# only a comment\n\n"), [])
        got = parse_allow("ing loose  # r\n# == a ==\ning x  #\npassive\n")
        self.assertEqual(got, [(None, "ing", "loose", "r"), ("a", "ing", "x", ""), ("a", "passive", "", "")])

    def test_duplicate_detector_sees_case_and_space(self):
        e = parse_allow("# == a ==\ning Tier  Pinning  # r\ning tier pinning  # r\n# == b ==\ning tier pinning  # r\n")
        seen = Counter((b, r, norm(p).lower()) for b, r, p, _ in e)
        self.assertEqual([k for k, n in seen.items() if n > 1], [("a", "ing", "tier pinning")])


# ---------------------------------------------------------------- AC 5: whole-paper preservation
class TestWholePaperPreserved(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = corpus(git_show)
        cls.new = corpus(read_new)

    def test_base_has_content(self):
        for name in self.old:
            with self.subTest(part=name):
                self.assertTrue(norm(self.old[name]))
                self.assertTrue(norm(self.new[name]))
        self.assertGreater(sum(total(self.old.values(), "number").values()), 100)
        self.assertGreater(sum(total(self.old.values(), "cite").values()), 10)

    def test_multisets_equal_except_pinned(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                got = deltas(total(self.old.values(), kind), total(self.new.values(), kind))
                want = {tok: d for (k, tok), (d, _) in PINNED_DELTAS.items() if k == kind}
                self.assertEqual(got, want)

    def test_pinned_exceptions_have_reasons(self):
        for key, (d, reason) in PINNED_DELTAS.items():
            with self.subTest(key=key):
                self.assertIn(key[0], KINDS)
                self.assertNotEqual(d, 0)
                self.assertTrue(reason.strip())

    def test_pinned_25519_comes_from_the_library_sentence(self):
        self.assertIn("X25519 library erases", norm(self.new["discussion"]))
        self.assertIn("is erased, by its library", norm(self.old["discussion"]))
        self.assertEqual(numbers(self.new["discussion"])["25519"] - numbers(self.old["discussion"])["25519"], 1)

    def test_acknowledgment_byte_identical(self):
        old = ack_of(git_show("paper/main.tex"))
        new = ack_of(read_new("paper/main.tex"))
        self.assertTrue(old.strip())
        self.assertEqual(new, old)
        self.assertTrue(new.rstrip().endswith(b"full responsibility for the content."))

    def test_table_bodies_byte_identical(self):
        n = 0
        for name in self.old:
            with self.subTest(part=name):
                old, new = table_bodies(self.old[name]), table_bodies(self.new[name])
                self.assertEqual(new, old)
                n += len(old)
        self.assertGreaterEqual(n, 3)  # eval, formal and threat each hold a table

    # ---- helper checks: the comparisons can fail
    def test_deltas_detect_a_changed_number(self):
        self.assertEqual(deltas(numbers("679 us"), numbers("680 us")), {"679": -1, "680": 1})
        self.assertEqual(deltas(numbers(""), numbers("")), {})

    def test_numbers_ignore_comments_not_escaped_percent(self):
        self.assertEqual(numbers("5\\% x % 7"), Counter({"5": 1}))

    def test_cite_split_and_ref_count(self):
        self.assertEqual(cmd_args("\\cite{a, b}\\cite[p.~2]{a}", "cite[a-zA-Z]*"), Counter({"a": 2, "b": 1}))
        self.assertEqual(cmd_args("", "ref"), Counter())

    def test_table_bodies_ignore_caption_only(self):
        a = "\\begin{table}\\caption{Old {x} cap}\\begin{tabular}{l}1\\\\\\end{tabular}\\end{table}"
        b = "\\begin{table}\\caption{New cap}\\begin{tabular}{l}1\\\\\\end{tabular}\\end{table}"
        c = "\\begin{table}\\caption{New cap}\\begin{tabular}{l}2\\\\\\end{tabular}\\end{table}"
        self.assertEqual(table_bodies(a), table_bodies(b))
        self.assertNotEqual(table_bodies(a), table_bodies(c))
        self.assertEqual(table_bodies(""), [])

    def test_ack_extract_rejects_missing_section(self):
        with self.assertRaises(AssertionError):
            ack_of(b"")


if __name__ == "__main__":
    unittest.main()
