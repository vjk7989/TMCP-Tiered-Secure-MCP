"""W6a discussion + conclusion tests (stdlib only).

Run: python -I tests/paper/test_discussion.py -v

Truth: docs/spec.md section 9 (A1b), ADR-009/010/011/024/025 in
architecture-record-document.md, paper/sections/formal.tex (weak queries stay
in the counts) and the ledger section (detection holds only under conditions).
No performance numbers here: they belong to sec:eval.
"""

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
DISCUSSION = SECTIONS_DIR / "discussion.tex"
CONCLUSION = SECTIONS_DIR / "conclusion.tex"
SPEC = ROOT / "docs" / "spec.md"
ADR = ROOT / "architecture-record-document.md"
STE = ROOT / "scripts" / "ste_check.py"
BUILD_SCRIPT = ROOT / "scripts" / "build_paper.sh"
BUILD_LOG = PAPER / "build" / "main.log"
BUILD_AUX = PAPER / "build" / "main.aux"
BUILD_PDF = PAPER / "build" / "main.pdf"
BUILD_TIMEOUT = 600

DISCUSSION_MAX_WORDS = 450
CONCLUSION_MAX_WORDS = 130
CONCLUSION_MAX_SENTENCES = 8

UNITS = (
    r"(?:ms|µs|us|ns|s|sec|seconds?|milliseconds?|microseconds?|minutes?|hours?"
    r"|%|percent|x|×|times|tx/s|ops/s|req/s|msg/s|messages per second|KiB|MiB|GiB|KB|MB|GB|bytes?)"
)
PERF_WORDS = r"\b(?:\d+(?:\.\d+)?\s*(?:-|–)?\s*fold|order of magnitude|orders of magnitude)\b"


# ---------------------------------------------------------------- helpers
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


def strip_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def tex(path):
    return strip_comments(path.read_text(encoding="utf-8"))


def prose(t):
    """Body text without headings, labels and list markup (keeps \\texttt contents)."""
    t = re.sub(r"\\(?:sub)*section\*?\{[^}]*\}", " ", t)
    t = re.sub(r"\\label\{[^}]*\}", " ", t)
    t = re.sub(r"~?\\ref\{[^}]*\}", " REF", t)
    t = re.sub(r"\\(?:begin|end)\{(?:itemize|inparaitem|enumerate)\}", " ", t)
    t = re.sub(r"\\item\b", " ", t)
    t = re.sub(r"\\(?:texttt|emph|textbf|textit)\{([^}]*)\}", r"\1", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def sentences(t):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", prose(t)) if s.strip()]


def words(t):
    return re.findall(r"[A-Za-z0-9][\w'/-]*", prose(t))


def subsection(t, title_pat):
    m = re.search(r"\\subsection\*?\{" + title_pat + r"[^}]*\}(.*?)(?=\\(?:sub)?section\*?\{|\Z)", t, flags=re.S | re.I)
    return m.group(1) if m else None


def items(t):
    m = re.search(r"\\begin\{(?:itemize|inparaitem)\}(.*?)\\end\{(?:itemize|inparaitem)\}", t, flags=re.S)
    if not m:
        return []
    return [re.sub(r"\s+", " ", x).strip() for x in re.split(r"\\item\b", m.group(1)) if x.strip()]


def spec_section(n):
    m = re.search(rf"^## {n} .*?(?=^## \d+ |\Z)", SPEC.read_text(encoding="utf-8"), flags=re.S | re.M)
    if not m:
        raise AssertionError(f"spec.md has no section {n}")
    return m.group(0)


def spec_row(scenario):
    for line in spec_section(9).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0] == scenario:
            return cells
    raise AssertionError(f"spec.md section 9 has no row {scenario}")


def adr(n):
    m = re.search(rf"^## ADR-{n:03d}:.*?(?=^## ADR-|\Z)", ADR.read_text(encoding="utf-8"), flags=re.S | re.M)
    if not m:
        raise AssertionError(f"ADR-{n:03d} missing")
    return m.group(0)


def run_build():
    bash = find_bash()
    if bash is None:
        raise unittest.SkipTest("bash not found")
    return subprocess.run(
        [bash, str(BUILD_SCRIPT)],
        cwd=str(ROOT), capture_output=True, text=True, errors="replace", timeout=BUILD_TIMEOUT,
    )


# ---------------------------------------------------------------- self-test of helpers
class TestHelpers(unittest.TestCase):
    def test_words_and_sentences_edge_inputs(self):
        self.assertEqual(words(""), [])
        self.assertEqual(sentences(""), [])
        self.assertEqual(len(sentences("One. Two. three.")), 2)  # lower-case start does not split
        self.assertEqual(words("\\section{Head}\\label{x} A b."), ["A", "b"])

    def test_items_empty_and_present(self):
        self.assertEqual(items("no list"), [])
        self.assertEqual(items("\\begin{itemize}\\item a\n\\item b\\end{itemize}"), ["a", "b"])


# ---------------------------------------------------------------- AC: structure
class TestStructure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tex(DISCUSSION)
        cls.c = tex(CONCLUSION)

    def test_sections_not_empty_or_placeholder(self):
        for name, t in (("discussion", self.d), ("conclusion", self.c)):
            self.assertGreater(len(words(t)), 20, f"{name} is empty")
            self.assertNotRegex(t, r"(?i)placeholder|TODO|TBD|XXX", f"{name} has a placeholder")

    def test_labels_once(self):
        self.assertEqual(self.d.count("\\label{sec:discussion}"), 1)
        self.assertRegex(self.d, r"\\section\{[^}]*\}\s*\\label\{sec:discussion\}")
        self.assertEqual(self.c.count("\\label{sec:conclusion}"), 1)
        self.assertRegex(self.c, r"\\section\{[^}]*\}\s*\\label\{sec:conclusion\}")

    def test_discussion_has_two_parts(self):
        # was three parts; "Where the Ledger Adds Value" moved to ledger.tex "Why a Ledger" (R1-P6)
        for pat in (r"Residual Risks", r"Limits"):
            self.assertIsNotNone(subsection(self.d, pat), f"discussion has no subsection {pat!r}")
        self.assertIsNone(subsection(self.d, r"Where the Ledger Adds Value"))

    def test_ledger_value_moved_to_ledger_section(self):
        # was test_ledger_value_and_no_value on the removed subsection; the same claims are in ledger.tex
        part = prose(subsection(tex(SECTIONS_DIR / "ledger.tex"), r"Why a Ledger") or "")
        self.assertRegex(part, r"(?i)neutral anchor", "where the ledger helps is missing")
        self.assertRegex(part, r"(?i)adds no value on the hot path", "ADR-009: hot path not named")
        self.assertRegex(part, r"(?i)transparency log", "ADR-010 baseline not compared")
        self.assertRegex(part, r"a revocation takes effect only after the block is final")
        self.assertRegex(part, r"A revocation does not end a live session, because the session ends at its expiry")


# ---------------------------------------------------------------- AC: no performance numbers
class TestNoPerformanceNumbers(unittest.TestCase):
    def check(self, name, t):
        p = prose(t)
        m = re.search(r"\d+(?:[.,]\d+)?\s*" + UNITS + r"(?![A-Za-z])", p)
        self.assertIsNone(m, f"{name}: performance number {m.group(0) if m else ''!r}; numbers belong to sec:eval")
        self.assertNotRegex(p, PERF_WORDS, f"{name}: quantitative speed claim")
        # Only scenario ids (A1b, L1) and 'Version 1' may carry digits.
        rest = re.sub(r"\b[AL]\d+[a-z]?\b", " ", p)
        rest = re.sub(r"\b[Vv]ersion 1\b", " ", rest)
        rest = re.sub(r"\$?2f\s*\+\s*1\$?|\$?3f\s*\+\s*1\$?|\$?f\s*\+\s*1\$?", " ", rest)
        nums = re.findall(r"(?<![\w$])\d+(?:\.\d+)?(?![\w])", rest)
        self.assertFalse(nums, f"{name}: bare numbers {nums}")

    def test_discussion(self):
        self.check("discussion", tex(DISCUSSION))

    def test_conclusion(self):
        self.check("conclusion", tex(CONCLUSION))

    def test_detector_catches_units(self):
        # Boundary: the detector must flag both '2 ms' and '2ms', not 'A1b'.
        for bad in ("takes 2 ms.", "takes 2ms.", "at 1.5 s.", "is 40% faster.", "500 tx/s here."):
            with self.assertRaises(AssertionError, msg=bad):
                self.check("probe", bad)
        self.check("probe", "Scenario A1b passes. Version 1 has one hop.")


class TestEvalRef(unittest.TestCase):
    def test_discussion_refers_to_eval(self):
        self.assertRegex(tex(DISCUSSION), r"\\ref\{sec:eval\}")

    def test_eval_ref_sits_with_cost_statement(self):
        s = [x for x in sentences(tex(DISCUSSION)) if "REF" in x]
        self.assertTrue(any(re.search(r"(?i)cost|measure|latency|timing", x) for x in s), s)


# ---------------------------------------------------------------- AC: A1b vs spec section 9
class TestA1b(unittest.TestCase):
    def test_spec_a1b_passes_everywhere(self):
        row = spec_row("A1b")
        self.assertEqual(row[-3:], ["pass", "pass", "pass"], row)

    def test_a1b_named_as_passing_in_every_tier(self):
        s = [x for x in sentences(tex(DISCUSSION)) if "A1b" in x]
        self.assertTrue(s, "A1b is not named in the discussion")
        self.assertTrue(
            any(re.search(r"passes in (?:all|every|each) tiers?|passes in plain, LITE and FULL", x) for x in s), s
        )
        for x in s:
            self.assertNotRegex(x, r"(?i)\b(?:block|blocked|fail|flag)", f"A1b contradicts spec section 9: {x}")

    def test_a1b_not_in_conclusion_as_blocked(self):
        self.assertNotRegex(prose(tex(CONCLUSION)), r"A1b[^.]*\bblock")


# ---------------------------------------------------------------- AC: residual risks
class TestResidualRisks(unittest.TestCase):
    RISKS = {
        "semantic poisoning": r"(?i)poison",
        # "injection in signed content" and "consent fatigue" moved to threat.tex Out of Scope, where
        # they were already stated (R1 page fit); TestResidualRisks no longer lists them here.
        "compromised issuer, registry or validators": r"(?i)compromised certificate issuer or identity registry[^.]*validator|validator[^.]*compromised certificate issuer or identity registry",
        "single-hop delegation": r"(?i)(?:one|single)[- ]hop",
        # "no view change" moved out: threat.tex Out of Scope and ledger.tex already state it (R1 page fit)
        "declared risk": r"(?i)declares? (?:its own )?risk|declared risk",
    }

    @classmethod
    def setUpClass(cls):
        part = subsection(tex(DISCUSSION), r"Residual Risks")
        cls.items = items(part or "")

    def test_list_present(self):
        self.assertGreaterEqual(len(self.items), len(self.RISKS), self.items)

    def test_each_risk_listed(self):
        for name, pat in self.RISKS.items():
            hits = [i for i in self.items if re.search(pat, i)]
            self.assertTrue(hits, f"residual risk missing: {name}")

    def test_declared_risk_matches_adr025(self):
        self.assertIn("never lowers risk because of the claim", adr(25))
        hit = [i for i in self.items if re.search(self.RISKS["declared risk"], i)]
        self.assertTrue(hit)
        self.assertRegex(hit[0], r"never lowers", "ADR-025: PDP never lowers risk because of the claim")

    def test_poisoning_is_registered_publisher(self):
        # A1a (unregistered/forged publisher) is blocked; only A1b stays open.
        self.assertIn("registered publisher", spec_row("A1b")[1])
        hit = [i for i in self.items if re.search(r"(?i)poison", i)]
        self.assertRegex(hit[0], r"(?i)\bregistered publisher")
        self.assertNotRegex(hit[0], r"(?i)unregistered|forged")


# ---------------------------------------------------------------- AC: limits of this study
class TestLimits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.part = prose(subsection(tex(DISCUSSION), r"Limits") or "")

    def test_adr011_basis(self):
        a = adr(11)
        self.assertIn("no LLM", a)
        self.assertIn("in-process", a)
        self.assertIn("RTT", a)

    def test_no_llm(self):
        self.assertRegex(self.part, r"(?i)(?:not|no)\b[^.]*\bLLM|LLM[^.]*\bnot\b")

    def test_in_process_timing(self):
        self.assertRegex(self.part, r"(?i)(?:one|single|same) process|in-process")
        self.assertRegex(self.part, r"(?i)timing|time")

    def test_no_network_rtt(self):
        self.assertRegex(self.part, r"(?i)(?:not|no)\b[^.]*(?:network round trip|RTT|network)")


# ---------------------------------------------------------------- AC: conclusion
class TestConclusion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = tex(CONCLUSION)
        cls.s = sentences(cls.c)
        cls.p = prose(cls.c)

    def test_sentence_count_boundary(self):
        self.assertGreaterEqual(len(self.s), 1)
        self.assertLessEqual(len(self.s), CONCLUSION_MAX_SENTENCES, self.s)

    def test_names_future_work(self):
        self.assertRegex(self.p, r"(?i)future work")
        fw = [x for x in self.s if re.search(r"(?i)future work", x)][0]
        self.assertRegex(fw, r"(?i)delegation|view change|user stud", "future work names no item")

    def test_covers_ac_topics(self):
        self.assertRegex(self.p, r"TMCP")
        self.assertRegex(self.p, r"(?i)ledger")
        self.assertRegex(self.p, r"(?i)off the hot path|hot path")
        self.assertRegex(self.p, r"(?i)equivocation")
        self.assertRegex(self.p, r"ProVerif|proof")
        self.assertRegex(self.p, r"(?i)mutation|mutant")
        self.assertRegex(self.p, r"(?i)does not help|no value|not help", "honest ledger verdict missing")

    def test_no_new_refs_in_conclusion(self):
        self.assertNotRegex(self.c, r"\\cite", "conclusion should not introduce citations")


# ---------------------------------------------------------------- claims vs sources
class TestClaims(unittest.TestCase):
    """Claims in both sections must not overstate formal.tex, the ledger section or ADR-024."""

    @classmethod
    def setUpClass(cls):
        cls.s = sentences(tex(DISCUSSION)) + sentences(tex(CONCLUSION))

    def test_ledger_does_not_prevent_split_view_unconditionally(self):
        for x in self.s:
            if re.search(r"(?i)\bprevents?\b", x) and re.search(r"(?i)split view|equivocat|fork", x):
                self.assertRegex(x, r"(?i)at most|while|unless|\bf\b", f"unconditional prevention claim: {x}")

    def test_vacuity_claim_keeps_weak_query_caveat(self):
        formal = tex(SECTIONS_DIR / "formal.tex")
        self.assertIn("The weak forms stay in the models and in the counts.", formal)
        for x in self.s:
            if re.search(r"(?i)vacuous", x):
                self.assertRegex(
                    x, r"(?i)weak|targeted|each query|every query",
                    f"vacuity claim drops formal.tex caveat (weak queries stay in counts): {x}",
                )

    def test_translog_no_detection_is_qualified(self):
        # ADR-010: baseline has no gossip; CT gossip closes part of the gap.
        self.assertIn("gossip", adr(10))
        for x in self.s:
            if re.search(r"(?i)transparency log (?:cannot|does not|do not)", x) or re.search(
                r"(?i)a transparency log does not\b", x
            ):
                self.assertRegex(x, r"(?i)gossip|baseline|without", f"unqualified translog claim: {x}")

    def test_validator_threshold_matches_adr024(self):
        # ADR-024: equivocation needs >= f+1 double-signers, not a majority.
        self.assertIn("f+1", adr(24))
        for x in self.s:
            self.assertNotRegex(x, r"(?i)majority of (?:the )?validators", f"threshold is f+1, not a majority: {x}")


# ---------------------------------------------------------------- P5: limits after the fix wave
CRATES = ROOT / "crates"

# Each translog limit of spec.md §8 -> the pattern that must name it in one residual-risk item.
TRANSLOG_LIMITS = {
    "no gossip": r"no gossip",
    "isolated clients unprotected": r"it does not protect two isolated clients",
    "bad consistency proof not attributable": r"cannot attribute it to the operator",
    "no time check": r"checks no time",
}

# Phrases that would overstate the code (spec.md §2, §5, §8).
STALE_DISCUSSION = {
    "canon claimed to be JCS": r"(?i)(?<!not the )JSON canonicalization scheme \(JCS\) form|\bis JCS\b|follows JCS",
    "strict verify claimed to reject mixed order": r"(?i)rejects?[^.]*mixed order",
    "strict verify claimed cofactored": r"(?i)cofactored equation|uses the cofactor\b",
    "revocation claimed to end a live session": r"(?i)revocation (?:ends|closes|terminates) (?:a|the) live session",
    "all secrets claimed erased": r"(?i)(?:all|every) (?:secrets?|keys?) (?:are|is) (?:erased|zeroi[sz]ed)",
    "translog claimed to check freshness": r"(?i)transparency log[^.]*checks? (?:the )?(?:time|freshness)",
}


def missing_translog_limits(item_texts):
    joined = [i for i in item_texts if re.search(r"(?i)transparency log", i)]
    return [n for n, p in TRANSLOG_LIMITS.items() if not any(re.search(p, i) for i in joined)]


def stale_hits(text):
    return [n for n, p in STALE_DISCUSSION.items() if re.search(p, text)]


def spec_text():
    return SPEC.read_text(encoding="utf-8")


class TestP5Discussion(unittest.TestCase):
    """P5 AC3: each new discussion fact is in spec.md and, where cheap, in the code."""

    @classmethod
    def setUpClass(cls):
        t = tex(DISCUSSION)
        cls.text = prose(t)
        cls.items = items(subsection(t, r"Residual Risks") or "")
        cls.limits = prose(subsection(t, r"Limits") or "")
        cls.spec = spec_text()

    def test_no_stale_phrase(self):
        self.assertEqual(stale_hits(self.text), [])

    def test_stale_detector_catches_each_phrase(self):
        old = [
            "Our canonical JSON follows JCS.",
            "Strict verification rejects keys of mixed order.",
            "They use the cofactored equation.",
            "A revocation ends the live session.",
            "All secrets are erased on drop.",
            "The transparency log client checks the time of each tree head.",
        ]
        for line in old:
            with self.subTest(line=line):
                self.assertTrue(stale_hits(line), line)
        self.assertEqual(stale_hits(""), [])

    def test_revocation_does_not_end_live_session(self):
        self.assertIn("A revoke does not end a live session; the session ends at `not_after`", self.spec)
        # was checked in discussion.tex; the sentence moved to ledger.tex "Why a Ledger" (R1-P6)
        self.assertRegex(prose(tex(SECTIONS_DIR / "ledger.tex")), r"A revocation does not end a live session, because the session ends at its expiry\.")

    def test_f_plus_1_double_signers(self):
        self.assertIn("With f+1 or more, two conflicting headers can both reach quorum.", self.spec)
        hit = [i for i in self.items if re.search(r"double signers", i)]
        self.assertEqual(len(hit), 1, self.items)
        self.assertRegex(hit[0], r"\$f\+1\$ double signers, two conflicting headers can both be final")
        # Boundary: the threshold is f+1, not f and not 2f+1.
        self.assertNotRegex(hit[0], r"\$f\$ double signers|\$2f\+1\$ double signers")

    def test_light_client_no_prev_linkage(self):
        self.assertIn("The client does not check `prev` linkage between headers. Safety needs at most f Byzantine validators.", self.spec)
        # was checked as a Residual Risks item; the item is a duplicate of ledger.tex and was cut
        # for the page budget (R2-F2a), so the claim is checked there.
        ledger = prose(tex(SECTIONS_DIR / "ledger.tex"))
        self.assertRegex(ledger, r"does not check the link between two headers")
        self.assertRegex(ledger, r"safety needs at most \$f\$ Byzantine validators")

    def test_translog_limits_all_listed(self):
        sec8 = spec_section(8)
        # was: "inclusion proofs only; no consistency proofs, no gossip" and "an older STH is accepted";
        # false for the stateful client of ADR-040 (spec 8 now)
        self.assertIn("Two clients that never share a head are not protected", sec8)
        self.assertIn("nothing is attributed, because a consistency proof is unsigned", sec8)
        self.assertIn("The STH `ts` is not checked", sec8)
        self.assertEqual(missing_translog_limits(self.items), [])

    def test_translog_limit_detector(self):
        # Rejection path: an item list that drops one limit is caught; an empty list misses all.
        full = [i for i in self.items if re.search(r"(?i)transparency log", i)]
        dropped = [x.replace("no gossip", "gossip") for x in full]
        self.assertEqual(missing_translog_limits(dropped), ["no gossip"])
        self.assertEqual(missing_translog_limits([]), list(TRANSLOG_LIMITS))

    def test_key_erasure(self):
        sec5 = spec_section(5)
        self.assertIn("The session keys are plain byte arrays in `Session` and are not erased", sec5)
        self.assertIn("`x25519_dalek::StaticSecret`, which that crate zeroizes on drop", sec5)
        hit = [i for i in self.items if re.search(r"(?i)erasure|erased", i)]
        self.assertEqual(len(hit), 1)
        self.assertRegex(hit[0], r"Session keys, the copy of the shared secret and the HKDF values stay in memory without erasure")
        self.assertRegex(hit[0], r"The X25519 library erases the ephemeral X25519 secret\. TMCP erases no other session secret")
        src = (CRATES / "tmcp-core" / "src" / "crypto.rs").read_text(encoding="utf-8")
        self.assertIn("pub use x25519_dalek::StaticSecret;", src)
        ws = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertRegex(ws, r'x25519-dalek = \{[^}]*"static_secrets"')
        self.assertNotRegex(ws, r"x25519-dalek = \{[^}]*default-features\s*=\s*false",
                            "x25519-dalek without default features loses zeroize")

    def test_canon_not_jcs(self):
        sec2 = spec_section(2)
        self.assertIn("Canonical JSON (`canon`) is NOT RFC 8785 (JCS)", sec2)
        self.assertIn("`canon` writes them exactly over the whole i64/u64 range", sec2)
        self.assertRegex(self.limits, r"Our canonical JSON is not the JSON canonicalization scheme \(JCS\)~?\\cite\{rfc8785\}?\.")
        self.assertRegex(self.limits, r"sorts keys by code point order and writes large integers exactly")
        src = (CRATES / "tmcp-core" / "src" / "canon.rs").read_text(encoding="utf-8")
        self.assertIn("This is not RFC 8785 (JCS): keys are sorted by UTF-8 bytes (code point order)", src)

    def test_strict_verification_claim(self):
        sec2 = spec_section(2)
        self.assertIn("checked with ed25519-dalek `verify_strict`", sec2)
        self.assertIn("It does not reject keys of mixed order.", sec2)
        self.assertIn("It does not reject non-canonical key encodings (y >= p).", sec2)
        self.assertIn("The check is cofactorless.", sec2)
        self.assertRegex(self.limits, r"Strict verification rejects a non-canonical signature scalar, a non-canonical commitment point, and a commitment point or key of small order\.")
        self.assertRegex(self.limits, r"A key of mixed order and a non-canonical key encoding pass this check")
        self.assertRegex(self.limits, r"equation is cofactorless, so a cofactored verifier can accept a signature that this check rejects")
        src = (CRATES / "tmcp-core" / "src" / "crypto.rs").read_text(encoding="utf-8")
        self.assertIn("vk.verify_strict(", src)
        self.assertNotIn(".verify(msg", src)

    def test_verify_strict_source_matches_claim(self):
        # The registry copy of the locked ed25519-dalek: verify_strict refuses only small-order
        # R and keys (no torsion-free check, so mixed-order keys pass) and compares R by bytes.
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        m = re.search(r'name = "ed25519-dalek"\nversion = "([^"]+)"', lock)
        self.assertIsNotNone(m)
        homes = [os.environ.get("CARGO_HOME"), "G:/cargo", str(Path.home() / ".cargo")]
        cands = [p for h in homes if h for p in Path(h).glob(f"registry/src/*/ed25519-dalek-{m.group(1)}")]
        if not cands:
            self.skipTest("ed25519-dalek source not in a local cargo registry")
        src = (cands[0] / "src" / "verifying.rs").read_text(encoding="utf-8")
        body = re.search(r"pub fn verify_strict\(.*?\n    \}\n", src, re.S).group(0)
        self.assertIn("signature_R.is_small_order() || self.point.is_small_order()", body)
        self.assertNotIn("is_torsion_free", body)
        self.assertIn("expected_R == signature.R", body)
        self.assertNotIn("mul_by_cofactor", body)


# ---------------------------------------------------------------- length
class TestLength(unittest.TestCase):
    def test_discussion_word_count(self):
        n = len(words(tex(DISCUSSION)))
        self.assertLessEqual(n, DISCUSSION_MAX_WORDS, f"discussion has {n} words")

    def test_conclusion_word_count(self):
        n = len(words(tex(CONCLUSION)))
        self.assertLessEqual(n, CONCLUSION_MAX_WORDS, f"conclusion has {n} words")


# ---------------------------------------------------------------- STE, refs, build
class TestSte(unittest.TestCase):
    def test_ste_check_exits_zero(self):
        r = subprocess.run(
            [sys.executable, "-I", str(STE), str(DISCUSSION), str(CONCLUSION)],
            capture_output=True, text=True, errors="replace",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestLabelsAndRefs(unittest.TestCase):
    def test_every_ref_resolves_statically(self):
        labels = set()
        for p in SECTIONS_DIR.glob("*.tex"):
            labels |= set(re.findall(r"\\label\{([^}]*)\}", tex(p)))
        for f in (DISCUSSION, CONCLUSION):
            for ref in re.findall(r"\\(?:auto|c|C|eq)?ref\{([^}]*)\}", tex(f)):
                self.assertIn(ref, labels, f"{f.name}: \\ref{{{ref}}} has no \\label")

    def test_every_cite_is_in_bib(self):
        bib = (PAPER / "refs.bib").read_text(encoding="utf-8")
        keys = set(re.findall(r"@\w+\s*\{\s*([^,\s]+)\s*,", bib))
        for f in (DISCUSSION, CONCLUSION):
            for grp in re.findall(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", tex(f)):
                for k in grp.split(","):
                    self.assertIn(k.strip(), keys, f"{f.name}: cite {k} not in refs.bib")


class TestBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_build()

    def test_build_passes(self):
        self.assertEqual(self.r.returncode, 0, (self.r.stdout + self.r.stderr)[-3000:])
        self.assertTrue(BUILD_PDF.is_file())

    def test_no_undefined_refs_or_cites_in_log(self):
        log = BUILD_LOG.read_text(encoding="utf-8", errors="replace")
        bad = re.findall(r"(?:Reference|Citation) `[^']*' on page \d+ undefined", log)
        self.assertFalse(bad, bad)
        self.assertNotIn("There were undefined references", log)

    def test_labels_in_aux(self):
        aux = BUILD_AUX.read_text(encoding="utf-8", errors="replace")
        for lab in ("sec:discussion", "sec:conclusion", "sec:eval"):
            self.assertIn(f"\\newlabel{{{lab}}}", aux)


class TestR1P6Review(unittest.TestCase):
    """R1-P6 review (diff + AC only): no limit of main's discussion is lost (each one is in
    discussion.tex or, for the absorbed ledger-value text, in ledger.tex); the conclusion is
    scoped to the suite and matches spec 9; stale ledger-vs-log phrases are gone."""

    # Every limit/risk of main's discussion.tex (git show main:paper/sections/discussion.tex)
    # as a pattern, with the file that must now hold it.
    MAIN_LIMITS = [
        ("discussion", r"poison a tool description"),
        ("discussion", r"A1b passes in all tiers"),
        ("threat", r"prompt injection inside content that a trusted server signs"),
        ("threat", r"consent fatigue"),
        ("discussion", r"\$?f\+1\$? or more validators"),
        ("discussion", r"two conflicting headers can both be final"),
        ("ledger", r"does not check the link between two headers"),
        ("discussion", r"checks no time"),
        ("discussion", r"without erasure"),
        ("discussion", r"erases the ephemeral X25519 secret"),
        ("discussion", r"one hop only"),
        ("threat", r"any party can stall a height"),
        ("ledger", r"has no view change"),
        ("discussion", r"agent declares its own risk"),
        ("discussion", r"does not use an LLM"),
        ("discussion", r"one process on one machine"),
        ("discussion", r"do not simulate the network round trip"),
        ("discussion", r"round trip and add it analytically"),
        ("discussion", r"do not cover time windows or Merkle paths"),
        ("discussion", r"not the JSON canonicalization scheme"),
        ("discussion", r"mixed order and a non-canonical key encoding pass"),
        ("discussion", r"cofactorless"),
        ("ledger", r"neutral anchor"),
        ("ledger", r"no value on the hot path"),
        ("ledger", r"MACs and need no block"),
        ("ledger", r"revocation takes effect only after the block is final"),
        ("ledger", r"revocation does not end a live session"),
        ("ledger", r"names the validators that sign two headers"),
        ("ledger", r"when all parties trust one operator"),
    ]

    @classmethod
    def setUpClass(cls):
        cls.files = {
            "discussion": prose(tex(DISCUSSION)),
            "ledger": prose(tex(SECTIONS_DIR / "ledger.tex")),
            "threat": prose(tex(SECTIONS_DIR / "threat.tex")),
        }
        cls.c = prose(tex(CONCLUSION))
        cls.cs = sentences(tex(CONCLUSION))

    def test_no_limit_of_main_discussion_is_lost(self):
        for where, pat in self.MAIN_LIMITS:
            with self.subTest(where=where, pat=pat):
                self.assertRegex(self.files[where], pat)

    def test_conclusion_word_limit_boundary(self):
        n = len(words(tex(CONCLUSION))) - 1  # minus the heading word "Conclusion"
        self.assertLessEqual(n, CONCLUSION_MAX_WORDS)
        self.assertGreater(n, 0)

    def test_conclusion_attack_claim_is_scoped_to_the_suite(self):
        s = [x for x in self.cs if re.search(r"(?i)blocks or flags", x)]
        self.assertEqual(len(s), 1, s)
        self.assertIn("in our suite", s[0])
        self.assertNotRegex(self.c, r"(?i)blocks (all|every) (attack|threat)s?\b(?![^.]*suite)")

    def test_conclusion_full_claim_matches_spec(self):
        # FULL: every row is block/flag except A1b (pass); L1b (detect) is outside the model.
        for line in spec_section(9).splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 6 and re.fullmatch(r"A\d+[ab]?", cells[0]):
                with self.subTest(row=cells[0]):
                    if cells[0] == "A1b":
                        self.assertEqual(cells[5], "pass")
                    else:
                        self.assertIn(cells[5], ("block", "flag"))

    def test_conclusion_lite_gaps_name_every_lite_pass_and_na_row(self):
        # "LITE also leaves agent impersonation (A11) open" implies LITE blocks or flags the
        # rest; spec 9 has LITE n/a for A9 and A10, so the sentence must name them too.
        gaps = []
        for line in spec_section(9).splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 6 and re.fullmatch(r"A\d+[ab]?", cells[0]) and cells[4] in ("pass", "n/a"):
                gaps.append(cells[0])
        self.assertEqual(sorted(gaps), ["A10", "A11", "A1b", "A9"])
        s = [x for x in self.cs if "LITE" in x]
        self.assertTrue(s)
        for g in ("A9", "A10", "A11"):
            with self.subTest(gap=g):
                self.assertTrue(any(re.search(rf"\b{g}\b", x) for x in s), f"LITE gap {g} not named: {s}")

    def test_quorum_prevents_split_view_not_equivocation(self):
        # a faulty validator can still equivocate (sign two headers); the quorum prevents two
        # conflicting FINAL headers (a split view), ledger.tex line "quorum intersection
        # prevents a split view".
        self.assertNotRegex(self.c, r"quorum prevents equivocation")

    def test_split_view_sentence_has_an_antecedent(self):
        # "only if one client sees both." has no noun for "both"
        self.assertNotRegex(self.c, r"sees both\s*\.")

    def test_stale_baseline_phrases_absent(self):
        both = self.files["discussion"] + " " + self.c
        for stale in (r"inclusion proofs only", r"no consistency proofs", r"keeps no tree head",
                      r"accepts an older tree head", r"permissioned ledger",
                      r"without gossip does not detect", r"cannot detect a split view without gossip"):
            with self.subTest(stale=stale):
                self.assertNotRegex(both, stale)

    def test_strict_update_path_risk_matches_adr038(self):
        self.assertIn("no crate does it", adr(38))
        self.assertRegex(self.files["discussion"], r"crates do not pass anchor registrations to the pin store")

    def test_limits_subsection_does_not_open_with_a_cost_pointer(self):
        lim = subsection(tex(DISCUSSION), r"Limits")
        self.assertIsNotNone(lim)
        first = sentences(lim)[0]
        self.assertNotRegex(first, r"reports the measured costs", "dangling cost pointer opens the limits")

    def test_helpers_on_empty_input(self):
        self.assertEqual(words(""), [])
        self.assertEqual(sentences(""), [])
        self.assertIsNone(subsection("", r"Limits"))


if __name__ == "__main__":
    unittest.main()
