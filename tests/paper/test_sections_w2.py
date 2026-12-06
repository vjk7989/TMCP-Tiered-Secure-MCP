"""W2 paper section tests: intro, background, threat (stdlib only).

Run: python -I tests/paper/test_sections_w2.py -v
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
SECTIONS_DIR = PAPER / "sections"
BIB = PAPER / "refs.bib"
SPEC = ROOT / "docs" / "spec.md"
STE = ROOT / "scripts" / "ste_check.py"
PLAIN_DIR = Path("G:/pavii-ade/.cache/papers/plain")

W2_SECTIONS = ["intro", "background", "threat"]
ARXIV_IDS = ["2601.17549", "2602.01129", "2603.22489", "2604.05969", "2604.07551"]
COPY_LIMIT = 8  # a shared run of this many words or more is a copy
THREAT_IDS = ["A1a", "A1b", "A2", "A3", "A3b", "A4", "A5", "A6", "A7", "A8",
              "A9", "A10", "A11", "L1", "L1b"]


# ---------------------------------------------------------------- helpers

def read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace")


def section_text(name):
    return read(SECTIONS_DIR / f"{name}.tex")


def strip_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def tex_to_prose(text):
    """Strip LaTeX commands, citations, refs and labels. Keep argument text."""
    t = strip_comments(text)
    t = re.sub(r"\\(?:cite[a-zA-Z]*|ref|eqref|autoref|label|begin|end)\*?"
               r"(?:\[[^\]]*\])?\{[^}]*\}(?:\{[^}]*\})?", " ", t)
    t = re.sub(r"\$[^$]*\$", " ", t)
    t = re.sub(r"\\[a-zA-Z]+\*?", " ", t)
    t = t.replace("~", " ").replace("``", " ").replace("''", " ")
    return t


def words(text):
    """Lowercase, punctuation removed (deleted, not spaced), split on whitespace.

    So "JSON-RPC 2.0" is two words ("jsonrpc 20"), as the AC states.
    """
    return re.sub(r"[^a-z0-9\s]+", "", text.lower()).split()


def longest_shared_run(a, b):
    """Longest run of consecutive words shared by word lists a and b.

    Returns (length, run). Grows k while some k-gram of a is in b.
    """
    if not a or not b:
        return 0, []
    best, best_run = 0, []
    k = 1
    while k <= min(len(a), len(b)):
        grams_b = {tuple(b[i:i + k]) for i in range(len(b) - k + 1)}
        hit = None
        for i in range(len(a) - k + 1):
            g = tuple(a[i:i + k])
            if g in grams_b:
                hit = list(g)
                break
        if hit is None:
            break
        best, best_run = k, hit
        k += 1
    return best, best_run


def bib_keys_by_eprint():
    keys, by_eprint = set(), {}
    for m in re.finditer(r"@\w+\s*\{\s*([^,\s]+)\s*,(.*?)(?=\n@|\Z)", read(BIB), re.S):
        keys.add(m.group(1))
        e = re.search(r"eprint\s*=\s*\{([^}]*)\}", m.group(2))
        if e:
            by_eprint[e.group(1).strip()] = m.group(1)
    return keys, by_eprint


def cite_keys(text):
    out = []
    for m in re.finditer(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", strip_comments(text)):
        out += [k.strip() for k in m.group(1).split(",") if k.strip()]
    return out


def norm_cell(s):
    s = s.strip().lower().replace("$", "")
    s = re.sub(r"\\textsuperscript\{[^}]*\}", "", s)
    s = s.replace("---", "-").replace("\u2014", "-").replace("\u2013", "-").replace("--", "-")
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"\s*:\s*", ": ", s)
    return s


def parse_tex_threats(text):
    m = re.search(r"\\label\{tab:threats\}(.*?)\\end\{tabular\}", strip_comments(text), re.S)
    if not m:
        return None
    body = m.group(1)
    body = body.split("\\midrule", 1)[1] if "\\midrule" in body else body
    body = body.split("\\bottomrule", 1)[0]
    rows = {}
    order = []
    for raw in body.split("\\\\"):
        raw = raw.strip()
        if not raw or raw.startswith("\\"):
            continue
        cells = [c.strip() for c in raw.split("&")]
        order.append(cells[0])
        rows[cells[0]] = cells
    return order, rows


def parse_spec_threats(text):
    m = re.search(r"^## 9 .*?$(.*?)(?=^## )", text, re.S | re.M)
    rows = {}
    order = []
    for line in m.group(1).splitlines():
        if not line.startswith("|"):
            if rows:
                break  # the first table only (equivocation.csv has a second one)
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells[0] in ("#", "") or set(cells[0]) <= set("-: "):
            continue
        order.append(cells[0])
        rows[cells[0]] = cells
    return order, rows


RESULT_PATTERNS = [
    r"\d\s*(?:\\%|%)",
    r"\d\s*percent",
    r"\d\s*(?:ms|µs|us|ns|s|sec|seconds|milliseconds)\b",
    r"\d\s*(?:x|\\times|×)\b",
    r"\d+(?:\.\d+)?\s*(?:times|x)\s+(?:faster|slower|more|less|lower|higher)",
    r"\d\s*(?:kb|mb|gb|tps|ops)\b",
    r"\b\d+(?:\.\d+)?\b",  # any remaining bare number in prose
]


def measured_claims(text):
    """Return suspicious numeric fragments in prose (refs/cites/labels removed)."""
    t = strip_comments(text)
    t = re.sub(r"\\(?:cite[a-zA-Z]*|ref|eqref|autoref|label)\*?\{[^}]*\}", " ", t)
    hits = []
    for p in RESULT_PATTERNS:
        hits += [m.group(0) for m in re.finditer(p, t, re.I)]
    return hits


def tex_sentences(text):
    """Split LaTeX prose into sentences (comments removed, cites kept).

    A sentence ends at . ! or ? followed by whitespace, at a blank line and
    at \\item. "51.1" does not end a sentence.
    """
    t = strip_comments(text)
    t = re.sub(r"\\item\b", "\n\n", t)
    out = []
    for para in re.split(r"\n\s*\n", t):
        for sent in re.split(r"(?<=[.!?])\s+", para):
            sent = " ".join(sent.split())
            if sent:
                out.append(sent)
    return out


CITE_RE = re.compile(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{[^}]+\}")


def uncited_numbers(text):
    """(fragment, sentence) for numbers in sentences that carry no \\cite.

    Our own results never carry a cite; a number in the same sentence as a
    cite is a third-party figure and is allowed.
    """
    hits = []
    for sent in tex_sentences(text):
        if CITE_RE.search(sent):
            continue
        hits += [(h, sent) for h in measured_claims(sent)]
    return hits


RW_DOC = ROOT / "docs" / "related-work.md"


def related_work_rows():
    """Key -> (arXiv id or None, doi or None) from docs/related-work.md."""
    rows = {}
    for line in read(RW_DOC).splitlines():
        if not line.startswith("| ") or line.startswith("| Key"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2 or set(cells[0]) <= set("-: "):
            continue
        key = cells[0].split()[0]
        arx = re.search(r"arXiv:(\d{4}\.\d{4,5})", cells[1])
        doi = re.search(r"doi (10\.[^\s,;]+)", cells[1])
        rows[key] = (arx.group(1) if arx else None, doi.group(1) if doi else None)
    return rows


# ---------------------------------------------------------------- tests

class TestHelpers(unittest.TestCase):
    """Edge cases of the checkers themselves (empty input, boundaries)."""

    def test_empty_inputs(self):
        self.assertEqual(words(""), [])
        self.assertEqual(longest_shared_run([], ["a"]), (0, []))
        self.assertEqual(longest_shared_run(["a"], []), (0, []))
        self.assertEqual(cite_keys(""), [])
        self.assertEqual(measured_claims(""), [])

    def test_run_boundary_7_vs_8(self):
        src = words("one two three four five six seven eight nine")
        seven = words("x one two three four five six seven y")
        eight = words("x one two three four five six seven eight y")
        self.assertEqual(longest_shared_run(seven, src)[0], COPY_LIMIT - 1)
        self.assertEqual(longest_shared_run(eight, src)[0], COPY_LIMIT)

    def test_normalisation_ignores_case_and_punctuation(self):
        self.assertEqual(words("Tool-Poisoning, (MCP)!"), ["toolpoisoning", "mcp"])
        self.assertEqual(words("JSON-RPC 2.0"), ["jsonrpc", "20"])

    def test_prose_strip_drops_cites_and_refs(self):
        p = words(tex_to_prose(r"See~\cite{a,b} and Section~\ref{sec:x}. \emph{Kept} % gone"))
        self.assertEqual(p, ["see", "and", "section", "kept"])

    def test_result_detector(self):
        self.assertTrue(measured_claims("cuts latency by 42\\%"))
        self.assertTrue(measured_claims("adds 3 ms"))
        self.assertTrue(measured_claims("is 2x faster"))
        self.assertTrue(measured_claims("is 1.5 times faster"))
        self.assertEqual(measured_claims(r"Section~\ref{sec:eval} reports the results."), [])
        self.assertEqual(measured_claims(r"a fact~\cite{rfc6962} % 99\% comment"), [])

    def test_uncited_numbers_probe(self):
        # number without a cite: rejected (would be our own result)
        self.assertTrue(uncited_numbers(r"TMCP cuts latency by 42\,\%."))
        self.assertTrue(uncited_numbers(r"It reports that 40.6\,\% changed silently."))
        # number with a cite in the same sentence: allowed (third-party figure)
        self.assertEqual(uncited_numbers(
            r"A census finds 51.1\,\% drift~\cite{kraishan2026drift}."), [])
        self.assertEqual(uncited_numbers(r"Prior work reports 3 ms~\citep[p.~2]{a,b}."), [])
        # a cite covers only its own sentence, not the next one
        hits = uncited_numbers(r"X takes 5 ms~\cite{a}. Ours takes 2 ms.")
        self.assertTrue(hits)
        self.assertTrue(all(s == "Ours takes 2 ms." for _, s in hits), hits)
        # no number / \ref only / comment only / empty: nothing
        self.assertEqual(uncited_numbers(r"Section~\ref{sec:eval} reports results."), [])
        self.assertEqual(uncited_numbers("% 99\\% in a comment"), [])
        self.assertEqual(uncited_numbers(""), [])

    def test_sentence_split(self):
        self.assertEqual(tex_sentences(r"It is 51.1\,\%. Next one!"),
                         [r"It is 51.1\,\%.", "Next one!"])
        self.assertEqual(tex_sentences("a\n\nb"), ["a", "b"])
        self.assertEqual(tex_sentences(r"\item one \item two"), ["one", "two"])
        self.assertEqual(tex_sentences(""), [])

    def test_cell_normalisation(self):
        self.assertEqual(norm_cell("---"), norm_cell("\u2014"))
        self.assertEqual(norm_cell(" Translog:pass "), "translog: pass")
        self.assertEqual(norm_cell("N/A"), "n/a")


class TestCopyCheck(unittest.TestCase):
    """AC: claims about other papers are paraphrased, not copied."""

    @classmethod
    def setUpClass(cls):
        cls.sources = {}
        for aid in ARXIV_IDS:
            p = PLAIN_DIR / f"{aid}.txt"
            cls.sources[aid] = words(read(p)) if p.exists() else None
        cls.sections = {s: words(tex_to_prose(section_text(s))) for s in W2_SECTIONS}

    def test_sources_present_and_non_empty(self):
        for aid, w in self.sources.items():
            with self.subTest(source=aid):
                self.assertIsNotNone(w, f"missing {PLAIN_DIR / (aid + '.txt')}")
                self.assertGreater(len(w), 1000)

    def test_sections_non_empty(self):
        for s, w in self.sections.items():
            with self.subTest(section=s):
                self.assertGreater(len(w), 50)

    def test_no_shared_run_of_8_words(self):
        report = []
        for s, sw in self.sections.items():
            for aid, src in self.sources.items():
                if src is None:
                    continue
                n, run = longest_shared_run(sw, src)
                report.append((s, aid, n, " ".join(run)))
        sys.stderr.write("\nlongest shared word runs (section, source, n, run):\n")
        for row in report:
            sys.stderr.write("  %-10s %s %2d  %s\n" % row)
        bad = [r for r in report if r[2] >= COPY_LIMIT]
        self.assertEqual(bad, [], f"copied runs of >= {COPY_LIMIT} words")


class TestThreatTable(unittest.TestCase):
    """AC: threat model with the spec section 9 table as LaTeX."""

    @classmethod
    def setUpClass(cls):
        cls.tex = parse_tex_threats(section_text("threat"))
        cls.spec = parse_spec_threats(read(SPEC))

    def test_table_and_label_exist_once(self):
        t = strip_comments(section_text("threat"))
        self.assertEqual(t.count(r"\label{tab:threats}"), 1)
        self.assertIsNotNone(self.tex)

    def test_exact_scenario_rows_in_order(self):
        order, _ = self.tex
        self.assertEqual(order, THREAT_IDS)

    def test_spec_has_same_rows(self):
        order, _ = self.spec
        self.assertEqual(order, THREAT_IDS)

    def test_six_columns_each_row(self):
        _, rows = self.tex
        for rid, cells in rows.items():
            with self.subTest(row=rid):
                self.assertEqual(len(cells), 6, cells)

    def test_outcomes_match_spec(self):
        _, tex_rows = self.tex
        _, spec_rows = self.spec
        for rid in THREAT_IDS:
            for col, name in ((3, "plain"), (4, "LITE"), (5, "FULL")):
                with self.subTest(row=rid, col=name):
                    self.assertEqual(norm_cell(tex_rows[rid][col]),
                                     norm_cell(spec_rows[rid][col]))

    def test_outcome_vocabulary(self):
        allowed = {"pass", "block", "flag", "n/a", "-",
                   "translog: detect", "ledger: block", "ledger: detect"}
        _, rows = self.tex
        for rid, cells in rows.items():
            for c in cells[3:6]:
                with self.subTest(row=rid, cell=c):
                    self.assertIn(norm_cell(c), allowed)


class TestRefsAndCites(unittest.TestCase):
    """AC: the build passes (no dangling refs/cites in W2 files)."""

    @classmethod
    def setUpClass(cls):
        cls.labels = set()
        for p in PAPER.rglob("*.tex"):
            if "build" in p.parts:
                continue
            cls.labels |= set(re.findall(r"\\label\{([^}]*)\}", strip_comments(read(p))))
        cls.keys, cls.by_eprint = bib_keys_by_eprint()

    def test_every_ref_has_label(self):
        for s in W2_SECTIONS:
            refs = re.findall(r"\\(?:ref|eqref|autoref|cref|Cref)\{([^}]*)\}",
                              strip_comments(section_text(s)))
            for r in refs:
                with self.subTest(section=s, ref=r):
                    self.assertIn(r, self.labels)

    def test_every_cite_key_in_bib(self):
        for s in W2_SECTIONS:
            for k in cite_keys(section_text(s)):
                with self.subTest(section=s, key=k):
                    self.assertIn(k, self.keys)

    def test_background_has_at_least_5_cites(self):
        self.assertGreaterEqual(len(cite_keys(section_text("background"))), 5)

    def test_background_cites_each_arxiv_paper(self):
        cited = set(cite_keys(section_text("background")))
        for aid in ARXIV_IDS:
            with self.subTest(arxiv=aid):
                self.assertIn(aid, self.by_eprint, f"no bib entry with eprint {aid}")
                self.assertIn(self.by_eprint[aid], cited)


class TestRelatedWorkVerified(unittest.TestCase):
    """W2b: each cited work from docs/related-work.md has a bib entry with the
    verified arXiv id / DOI. (Copy check skipped: only abstracts exist.)"""

    @classmethod
    def setUpClass(cls):
        cls.rows = related_work_rows()
        cls.bib = read(BIB)
        cls.cited = set(cite_keys(section_text("intro")) + cite_keys(section_text("background")))

    def entry(self, key):
        m = re.search(r"@\w+\s*\{\s*" + re.escape(key) + r"\s*,(.*?)(?=\n@|\Z)", self.bib, re.S)
        return m.group(1) if m else None

    def doc_cell(self, key):
        for line in read(RW_DOC).splitlines():
            if line.startswith("| " + key + " ") or line.startswith("| " + key + "|"):
                return line.split("|")[2]
        return ""

    def test_doc_lists_twenty_three_works(self):
        # 10 works + MCPS, CoSi, Catena, CONIKS (ADR-040) + the five core arXiv papers
        # that the intro and background already cite (rows added 2026-12-05, R1-P7)
        # + CHAINIAC, IKP, BFT forensics, CaMeL (R2, 2026-12-06)
        self.assertEqual(len(self.rows), 23, sorted(self.rows))

    def test_cited_related_work_ids_match_doc(self):
        for key, (arx, doi) in self.rows.items():
            if key not in self.cited:
                continue
            with self.subTest(key=key):
                body = self.entry(key)
                self.assertIsNotNone(body, f"{key} cited but not in refs.bib")
                if arx:
                    # a venue version may be cited by its pages instead of the preprint id
                    pages = re.search(r"pp\. (\d+)\D(\d+)", self.doc_cell(key))
                    ok = arx in body or (pages and re.search(
                        r"pages\s*=\s*\{%s-+%s\}" % pages.groups(), body))
                    self.assertTrue(ok, f"{key}: neither arXiv {arx} nor venue pages in bib")
                if doi:
                    self.assertIn(doi.lower(), body.lower())


class TestIntroNoResults(unittest.TestCase):
    """AC: no numeric results of OUR system in the intro (cited figures allowed)."""

    def test_intro_has_no_measured_numbers(self):
        """A number is allowed only in a sentence that carries a \\cite."""
        # ADR-050: paper-writing guide. The teaser figure caption states the key
        # results, so figure environments are exempt; the prose stays checked.
        prose = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", " ",
                       section_text("intro"), flags=re.S)
        self.assertEqual(uncited_numbers(prose), [])

    def test_intro_points_to_eval_by_ref(self):
        self.assertIn(r"\ref{sec:eval}", section_text("intro"))


class TestSte(unittest.TestCase):
    """AC: ASD-STE100 prose, sentences <= 25 words."""

    def test_ste_check_passes(self):
        files = [str(SECTIONS_DIR / f"{s}.tex") for s in W2_SECTIONS]
        r = subprocess.run([sys.executable, "-I", str(STE), *files],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


# ---------------------------------------------------------------- R1: review fix round (D3)
ADR = ROOT / "architecture-record-document.md"
REPLAY_RS = ROOT / "crates" / "tmcp-core" / "src" / "replay.rs"
REVOCATION_PV = ROOT / "proofs" / "revocation.pv"
R1_ROWS = ["A4", "A8", "L1", "L1b"]   # rows the R1 diff changed or added
MECH_FILLER = {"and", "the", "a", "of", "+", "/", ";", "(", ")"}

# Phrases the R1 review removed (docs/reviews/r1-fix-plan.md).
STALE_R1_THREAT = {
    "L1 translog outcome pass (now detect)": r"translog:\s*pass",
    "L1 named operator equivocation (now split view)": r"Log operator equivocation",
    "plain MCP passes every attack (A9, A10 are n/a)": r"Plain MCP passes every attack",
    "A4 LITE block (now flag)": r"A4 &[^\\]*& pass & block & block",
}


def mech_words(cell):
    """Content words of a mechanism cell; 'quorum $2f+1$' keeps '2f+1' as one word."""
    t = cell.lower().replace("$", "")
    t = re.sub(r"[;/()]", " ", t)
    t = re.sub(r"(?<![\w+])\+(?![\w])", " ", t)
    return {w.strip(",.") for w in t.split()} - MECH_FILLER - {""}


def spec_section8():
    m = re.search(r"^## 8 .*?$(.*?)(?=^## )", read(SPEC), re.S | re.M)
    return m.group(1) if m else ""


class TestR1Threat(unittest.TestCase):
    """R1-P1 AC: L1/L1b split-view rows, A4 LITE flag, host and clock assumptions,
    withholding; the table equals spec section 9."""

    @classmethod
    def setUpClass(cls):
        cls.raw = strip_comments(section_text("threat"))
        cls.tex_order, cls.tex_rows = parse_tex_threats(section_text("threat"))
        cls.spec_order, cls.spec_rows = parse_spec_threats(read(SPEC))
        cls.sents = tex_sentences(section_text("threat"))
        cls.caption = re.search(r"\\caption\{(.*?)\}\s*\\label\{tab:threats\}", cls.raw, re.S).group(1)

    def one(self, pat):
        hits = [s for s in self.sents if re.search(pat, s)]
        self.assertEqual(len(hits), 1, f"want exactly one sentence matching {pat!r}: {hits}")
        return hits[0]

    # -- table equals spec section 9
    def test_spec_rows_include_l1b_and_end_before_csv_table(self):
        self.assertEqual(self.spec_order[-2:], ["L1", "L1b"])
        self.assertNotIn("translog", self.spec_order)   # the equivocation.csv table is not parsed

    def test_changed_rows_add_no_mechanism_beyond_spec(self):
        # The paper may shorten a mechanism, never add a claim the spec does not make.
        for rid in R1_ROWS:
            with self.subTest(row=rid):
                extra = mech_words(self.tex_rows[rid][2]) - mech_words(self.spec_rows[rid][2])
                self.assertEqual(extra, set(), f"{rid}: tex mechanism adds {extra}")

    def test_l1_and_l1b_scenarios_equal_spec(self):
        for rid in ("L1", "L1b"):
            with self.subTest(row=rid):
                self.assertEqual(norm_cell(self.tex_rows[rid][1]), norm_cell(self.spec_rows[rid][1]))

    def test_mech_words_rejects_an_added_qualifier(self):
        # Rejection path and empty input of the subset check.
        self.assertEqual(mech_words("Revocation set, once the proof is delivered") - mech_words("revocation set"),
                         {"once", "proof", "is", "delivered"})
        self.assertEqual(mech_words("quorum $2f+1$"), {"quorum", "2f+1"})
        self.assertEqual(mech_words(""), set())
        self.assertEqual(norm_cell(""), "")

    # -- detect footnote
    def test_every_detect_cell_carries_the_footnote_and_nothing_else_does(self):
        for rid, cells in self.tex_rows.items():
            for c in cells[3:6]:
                with self.subTest(row=rid, cell=c):
                    has_mark = r"\textsuperscript{a}" in c
                    self.assertEqual(has_mark, "detect" in c, c)

    def test_footnote_matches_spec_detect_sentence(self):
        note = "In the detect cases (translog L1, ledger L1b), two isolated clients accept."
        self.assertIn(note, read(SPEC))
        self.assertIn(chr(92) + "textsuperscript{a}" + note, self.caption)

    def test_caption_defines_every_outcome_word(self):
        for word in ("Pass:", "Block:", "Flag:", "Detect:", "n/a:", "A dash:"):
            with self.subTest(word=word):
                self.assertIn(word, self.caption)

    # -- attacker and scope sentences
    def test_l1b_exceeds_the_bound(self):
        self.one(r"Scenario L1b deliberately exceeds this bound")
        self.assertIn("outside the threat model", self.spec_rows["L1b"][2])
        self.assertIn("outside the threat model", self.tex_rows["L1b"][2])

    def test_clock_bound_equals_replay_window(self):
        s = self.one(r"Clock skew plus delivery delay stays within 30 seconds")
        want = int(re.search(r"pub const WINDOW_SECS: u64 = (\d+);", read(REPLAY_RS)).group(1))
        self.assertEqual(int(re.search(r"within (\d+) seconds", s).group(1)), want)

    def test_host_trust_matches_adr_028(self):
        self.one(r"The host is trusted: a malicious host can strip taint labels, which is out of scope")
        adr = read(ADR)
        sec = adr[adr.index("## ADR-028"):]
        sec = sec[:sec.index("\n## ADR-", 1)]
        self.assertIn("a malicious host can send []", sec)
        self.assertIn("not a defence against a malicious host", sec)

    def test_withholding_bounded_by_expiry(self):
        self.one(r"withholds ledger or log proofs delays a revocation until the certificate expires")
        spec = read(SPEC)
        self.assertIn("A session ends at `not_after`. LITE: `cert.expires_at`.", spec)
        self.assertIn("the attacker may withhold proofs", read(REVOCATION_PV))

    # -- spec section 8 head rule (R1-S1)
    def test_spec_head_rule_lists_all_five_cases(self):
        sec = spec_section8()
        for case in ("no head: accept",
                     "same size and same root: ok",
                     "same size and a different root (both heads signed by the operator): `Equivocation(Fork{first, second})`, and the latch is set",
                     "larger size: `verify_consistency(old, new)` must pass, else `BadConsistency`",
                     "smaller size: `StaleHead`"):
            with self.subTest(case=case):
                self.assertIn(case, sec)

    def test_spec_bad_consistency_is_not_attributed(self):
        sec = spec_section8()
        self.assertIn("the old head is kept, the latch is not set and nothing is attributed", sec)
        self.assertIn("`TlogEvidence::check(op_pk)` is true iff both signatures verify under `op_pk`, "
                      "the two sizes are equal and the two roots differ", sec)

    def test_spec_drops_stateless_translog(self):
        sec = spec_section8()
        self.assertNotIn("keeps no STH state", sec)
        self.assertNotIn("no consistency proofs", sec)

    # -- stale phrases (rejection path)
    def test_no_stale_phrase(self):
        hits = [n for n, p in STALE_R1_THREAT.items() if re.search(p, self.raw)]
        self.assertEqual(hits, [])

    def test_stale_detector_catches_each_old_phrase(self):
        old = [
            r"L1 & Log operator equivocation & Quorum & --- & translog: pass & ledger: block \\",
            "Plain MCP passes every attack.",
            r"A4 & Cross-server exfiltration & LITE prompt; FULL taint and PDP & pass & block & block \\",
        ]
        hits = sorted(n for line in old for n, p in STALE_R1_THREAT.items() if re.search(p, line))
        self.assertEqual(hits, sorted(STALE_R1_THREAT))
        self.assertEqual([n for n, p in STALE_R1_THREAT.items() if re.search(p, "")], [])


def bib_entry(key):
    m = re.search(r"@(\w+)\s*\{\s*" + re.escape(key) + r"\s*,(.*?)(?=\n@|\Z)", read(BIB), re.S)
    return (m.group(1).lower(), m.group(2)) if m else (None, None)


def bib_field(body, name):
    m = re.search(r"\b" + name + r"\s*=\s*\{((?:[^{}]|\{[^{}]*\})*)\}", body or "")
    return m.group(1).strip() if m else None


def doc_work_cell(key):
    for line in read(RW_DOC).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0].split() and cells[0].split()[0] == key:
            return cells[1]
    return ""


def norm_authors(field):
    """'A. B. Name and C. Other' or 'A. B. Name, C. Other.' -> ['A. B. Name', 'C. Other']."""
    parts = re.split(r"\s+and\s+|,\s*", field.strip().rstrip("."))
    return [" ".join(p.split()) for p in parts if p.strip()]


class TestR1P7Review(unittest.TestCase):
    """R1-P7 review (diff + AC only): new bib entries equal docs/related-work.md; MCPS is
    named and contrasted accurately; novelty is scoped; facts of the five core papers are
    in their full texts; the anchor has one name."""

    NEW = {
        # key: (type, venue regex, pages or None, doi or None)
        "syta2016cosi": ("inproceedings", r"Security and Privacy", "526--545", "10.1109/SP.2016.38"),
        "tomescu2017catena": ("inproceedings", r"Security and Privacy", None, "10.1109/SP.2017.19"),
        "melara2015coniks": ("inproceedings", r"USENIX Security", "383--398", None),
    }

    @classmethod
    def setUpClass(cls):
        cls.intro = section_text("intro")
        cls.bg = section_text("background")
        cls.both = strip_comments(cls.intro) + "\n" + strip_comments(cls.bg)

    def test_new_bib_entries_equal_doc_rows(self):
        for key, (typ, venue, pages, doi) in self.NEW.items():
            with self.subTest(key=key):
                t, body = bib_entry(key)
                self.assertEqual(t, typ)
                cell = doc_work_cell(key)
                self.assertTrue(cell, f"{key} not in related-work.md")
                doc_authors = norm_authors(re.split(r"(?<=[a-z])\.\s", cell, maxsplit=1)[0])
                bib_authors = norm_authors(bib_field(body, "author"))
                self.assertEqual(bib_authors, doc_authors)
                self.assertRegex(bib_field(body, "booktitle"), venue)
                year = re.search(r"(?:S&P|Security) (20\d\d)", cell).group(1)
                self.assertEqual(bib_field(body, "year"), year)
                self.assertEqual(bib_field(body, "pages"), pages)
                if pages:
                    self.assertIn("pp. " + pages.replace("--", "-"), cell)
                self.assertEqual(bib_field(body, "doi"), doi)
                if doi:
                    self.assertIn("doi " + doi, cell)

    def test_mcps_bib_entry_equals_doc_row(self):
        t, body = bib_entry("sharif2026mcps")
        self.assertEqual(t, "misc")
        cell = doc_work_cell("sharif2026mcps")
        self.assertEqual(bib_field(body, "author"), "R. Sharif")
        self.assertIn("draft-sharif-mcps-secure-mcp-01", bib_field(body, "howpublished"))
        self.assertIn("draft-sharif-mcps-secure-mcp-01", cell)
        self.assertIn("21 Aug 2026", bib_field(body, "note"))
        self.assertIn("21 Aug 2026", cell)
        self.assertRegex(bib_field(body, "note"), r"(?i)work in progress")

    def test_mcps_is_named_where_it_is_first_cited(self):
        # "Unlike MCPS, ..." needs the name at the citation, else the reader cannot map it.
        for name, text in (("intro", self.intro), ("background", self.bg)):
            with self.subTest(section=name):
                s = [x for x in tex_sentences(text) if "sharif2026mcps" in x]
                self.assertTrue(s, f"{name} does not cite MCPS")
                self.assertIn("MCPS", s[0], s[0])

    def test_mcps_contrast_names_only_what_mcps_lacks(self):
        # related-work.md: no session keys or MACs, no taint, no ledger/log, no formal analysis.
        cell = " ".join(read(RW_DOC).split("| sharif2026mcps |", 1)[1].split("\n", 1)[0].split())
        for lack in ("No session keys or MACs", "no taint", "no ledger or transparency log", "no formal analysis"):
            self.assertIn(lack, cell)
        for x in tex_sentences(self.both):
            if re.search(r"Unlike MCPS|MCPS (has|lacks) no|MCPS does not", x):
                with self.subTest(s=x):
                    self.assertNotRegex(x, r"(?i)replay|downgrade|tool signature|nonce|passport|JCS")

    def test_mcps_description_covers_replay_and_downgrade(self):
        # MCPS has nonce + timestamp replay protection and transcript binding against
        # downgrade; the text must not leave A5/A7 defences looking new relative to it.
        s = " ".join(x for x in tex_sentences(self.both) if "sharif2026mcps" in x)
        self.assertRegex(s, r"ECDSA")
        self.assertRegex(s, r"tool signatures")
        self.assertRegex(s, r"L0--L4")
        self.assertRegex(s, r"(?i)replay|nonce")
        self.assertRegex(s, r"(?i)downgrade")

    def test_novelty_claims_are_scoped(self):
        for x in tex_sentences(self.both):
            if re.search(r"(?i)\bthe first\b|\bno (prior|other|MCP)\b|\bnovel\b", x) and not re.search(r"(?i)do not claim", x):
                with self.subTest(s=x):
                    self.assertRegex(x, r"(?i)to our knowledge")
                    self.assertRegex(x, r"MCP")

    def test_profiles_are_tmcp_terms_not_prior_work_terms(self):
        # AttestMCP has no "LITE profile" and SMCP no "FULL profile"
        self.assertNotRegex(self.both, r"LITE profile of AttestMCP|FULL profile of SMCP")

    def test_anchor_has_one_name_across_sections(self):
        # ADR-040: "quorum-signed (k-of-n cosigned) log"
        self.assertIn("quorum-signed (k-of-n cosigned) log", read(ROOT / "architecture-record-document.md"))
        allsec = " ".join(strip_comments(read(p)) for p in sorted(SECTIONS_DIR.glob("*.tex")))
        self.assertNotRegex(allsec, r"quorum-cosigned")

    def test_core_paper_facts_are_in_full_texts(self):
        facts = {
            "2601.17549": [r"has not been formally verified"],
            "2603.22489": [r"Critical \(46\.5/50\) in our DREAD analysis", r"57 threats"],
            "2604.05969": [r"7 threat categories and 23 attack vectors", r"has not been implemented or empirically evaluated",
                           r"91% theoretical coverage"],
            "2604.07551": [r"transport, host, and registry/supply-chain--remain under-defended"],
        }
        for arx, pats in facts.items():
            f = PLAIN_DIR / f"{arx}.txt"
            if not f.is_file():
                self.skipTest(f"{f} missing")
            body = " ".join(read(f).split())
            for p in pats:
                with self.subTest(arx=arx, p=p):
                    self.assertRegex(body, p)

    def test_core_paper_claims_in_text_match_doc(self):
        p = " ".join(tex_to_prose(self.both).split())
        self.assertRegex(p, r"not formally verified")
        self.assertRegex(p, r"23 attack vectors in 7 categories")
        self.assertRegex(p, r"analytical and not implemented")
        self.assertRegex(p, r"scores tool poisoning as critical")
        self.assertNotRegex(p, r"worst client-side threat")
        self.assertRegex(p, r"remain under-defended")
        self.assertNotRegex(p, r"MCPShield[^.]*no identity system")

    def test_helpers_edge_inputs(self):
        self.assertEqual(bib_entry("no-such-key"), (None, None))
        self.assertIsNone(bib_field("", "author"))
        self.assertIsNone(bib_field(None, "author"))
        self.assertEqual(doc_work_cell("no-such-key"), "")
        self.assertEqual(norm_authors("A. B. Name and C. Other"), ["A. B. Name", "C. Other"])


if __name__ == "__main__":
    unittest.main()
