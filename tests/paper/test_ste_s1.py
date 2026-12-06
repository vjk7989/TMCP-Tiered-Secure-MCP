"""STE-S1 tests: ASD-STE100 rewrite of ledger.tex, discussion.tex, conclusion.tex (stdlib only).

Run: python -I -m pytest tests/paper/test_ste_s1.py -q

Base for meaning preservation: `git show db07aa4:<file>`. Truth for agents of
rewritten active sentences: docs/spec.md sections 4, 8 and 9, crates/tmcp-ledger/src/translog.rs
and crates/tmcp-core/src/crypto.rs.
"""

import importlib.util
import re
import subprocess
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECTIONS_DIR = ROOT / "paper" / "sections"
SPEC = ROOT / "docs" / "spec.md"
TRANSLOG = ROOT / "crates" / "tmcp-ledger" / "src" / "translog.rs"
CRYPTO = ROOT / "crates" / "tmcp-core" / "src" / "crypto.rs"
STE_PATH = ROOT / "scripts" / "ste_check.py"
ALLOW_PATH = ROOT / "scripts" / "ste_allow.txt"
BASE_REV = "db07aa4"  # ste-rewrite when the developer branches were cut
FILES = ("ledger", "discussion", "conclusion")

QUALIFIERS = ("not", "no", "only", "at most", "at least", "every", "each", "except",
              "unless", "if", "until", "about", "upper bound")
MODALS = ("can", "cannot", "may", "helps", "help")
# A qualifier drop that was hand-checked: (file, qualifier) -> allowed drop.
# discussion: "only the ephemeral X25519 secret is erased" became "The X25519 library erases the
# ephemeral X25519 secret. TMCP erases no other session secret." (same scope, STE-S5-F1).
# ledger: "if it does not include the transaction" became "if the proposer omits the transaction"
# (same meaning, the negation is in the verb; STE-S5-F1).
PINNED_DROPS = {("discussion", "only"): 1, ("ledger", "not"): 1}
# Extra number tokens that were hand-checked: "the X25519 library" names x25519_dalek (spec 5).
PINNED_EXTRA_NUMBERS = {"discussion": Counter({"25519": 1})}

CONCLUSION_MAX_WORDS = 130
CONCLUSION_MAX_SENTENCES = 8


def _load_ste():
    spec = importlib.util.spec_from_file_location("ste_check", STE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ste = _load_ste()


# ---------------------------------------------------------------- helpers
def strip_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def new_raw(name):
    return (SECTIONS_DIR / f"{name}.tex").read_text(encoding="utf-8")


def base_raw(name):
    r = subprocess.run(["git", "show", f"{BASE_REV}:paper/sections/{name}.tex"], cwd=ROOT,
                       capture_output=True, encoding="utf-8")
    if r.returncode != 0:
        raise unittest.SkipTest(f"base {BASE_REV} not available: {r.stderr.strip()}")
    return r.stdout


def prose(t):
    """Comment-free body text, LaTeX markup removed, math kept as text."""
    t = strip_comments(t)
    t = re.sub(r"\\(?:sub)*section\*?\{[^}]*\}", " ", t)
    t = re.sub(r"\\label\{[^}]*\}", " ", t)
    t = re.sub(r"~?\\ref\{[^}]*\}", " REF", t)
    t = re.sub(r"~?\\cite[a-zA-Z]*\{[^}]*\}", " ", t)
    t = re.sub(r"\\(?:begin|end)\{(?:itemize|inparaitem|enumerate)\}", " ", t)
    t = re.sub(r"\\item\b", " ", t)
    t = re.sub(r"\\text\{([^}]*)\}", r"\1", t)
    t = re.sub(r"\\bmod\b", "mod", t)
    t = re.sub(r"\\(?:texttt|emph|textbf|textit)\{([^}]*)\}", r"\1", t)
    t = t.replace("$", "").replace("~", " ")
    return re.sub(r"\s+", " ", t).strip()


def sentences(t):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", prose(t)) if s.strip()]


def count(word, text):
    rx = r"(?i)(?<![\w-])" + r"\s+".join(map(re.escape, word.split())) + r"(?![\w-])"
    return len(re.findall(rx, text))


def tokens(kind, raw):
    t = strip_comments(raw)
    pats = {
        "number": r"\d+(?:\.\d+)?",
        "cite": r"\\cite[a-zA-Z]*\{([^}]*)\}",
        "ref": r"\\ref\{([^}]*)\}",
        "label": r"\\label\{([^}]*)\}",
        "texttt": r"\\texttt\{([^}]*)\}",
    }
    found = re.findall(pats[kind], t)
    if kind == "cite":
        found = [k.strip() for g in found for k in g.split(",")]
    return Counter(found)


def table_cells(raw):
    cells = []
    pat = r"\\begin\{tabular\*?\}(?:\{[^}]*\})+(.*?)\\end\{tabular\*?\}"
    for body in re.findall(pat, strip_comments(raw), flags=re.S):
        for row in body.split(r"\\"):
            cells += [c.strip() for c in row.split("&") if c.strip()]
    return Counter(cells)


def allow_blocks():
    blocks, cur = {}, None
    for line in ALLOW_PATH.read_text(encoding="utf-8").splitlines():
        m = re.match(r"#\s*==\s*(\S+)\s*==", line.strip())
        if m:
            cur = m.group(1)
            blocks[cur] = []
        elif cur and line.strip() and not line.strip().startswith("#"):
            blocks[cur].append(line.strip())
    return blocks


def words_with_math(sentence_tex):
    """R-a count where each math token counts as a word: `$f+1$` -> one word."""
    return ste.count_words(re.sub(r"\$[^$]*\$", "M", sentence_tex))


# ---------------------------------------------------------------- helper edges
class TestHelpers(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual(prose(""), "")
        self.assertEqual(sentences(""), [])
        self.assertEqual(count("only", ""), 0)
        self.assertEqual(sum(tokens("number", "").values()), 0)
        self.assertEqual(table_cells(""), Counter())
        self.assertEqual(words_with_math(""), 0)

    def test_count_respects_word_boundaries(self):
        self.assertEqual(count("not", "cannot nothing not-yet knot"), 0)
        self.assertEqual(count("no", "No node, no."), 2)
        self.assertEqual(count("at most", "at\nmost at mostly"), 1)

    def test_comment_digits_are_ignored(self):
        self.assertEqual(tokens("number", "a 5 % 7 here\n"), Counter({"5": 1}))
        self.assertEqual(tokens("number", r"50\% of 3"), Counter({"50": 1, "3": 1}))

    def test_math_token_counts_as_one_word(self):
        self.assertEqual(words_with_math(r"With $f+1$ double signers."), 4)
        self.assertEqual(ste.count_words(ste.clean(r"With $f+1$ double signers.")), 3)

    def test_cite_split_and_table_cells(self):
        self.assertEqual(tokens("cite", r"\cite{a, b}\citep{a}"), Counter({"a": 2, "b": 1}))
        self.assertEqual(table_cells(r"\begin{tabular}{ll} x & y \\ z & \end{tabular}"),
                         Counter({"x": 1, "y": 1, "z": 1}))


# ---------------------------------------------------------------- AC1 meaning preservation
class TestMeaningPreserved(unittest.TestCase):
    def test_token_multisets_equal_base(self):
        for name in FILES:
            b, n = base_raw(name), new_raw(name)
            for kind in ("cite", "ref", "label", "texttt"):
                with self.subTest(file=name, kind=kind):
                    self.assertEqual(tokens(kind, n), tokens(kind, b))
            with self.subTest(file=name, kind="number"):
                extra = PINNED_EXTRA_NUMBERS.get(name, Counter())
                self.assertEqual(tokens("number", n), tokens("number", b) + extra)
            with self.subTest(file=name, kind="table cells"):
                self.assertEqual(table_cells(n), table_cells(b))

    def test_qualifiers_do_not_drop(self):
        for name in FILES:
            b, n = prose(base_raw(name)), prose(new_raw(name))
            for q in QUALIFIERS:
                with self.subTest(file=name, qualifier=q):
                    allowed = PINNED_DROPS.get((name, q), 0)
                    self.assertGreaterEqual(count(q, n), count(q, b) - allowed)

    def test_modal_strength_does_not_drop(self):
        for name in FILES:
            b, n = prose(base_raw(name)), prose(new_raw(name))
            for m in MODALS:
                with self.subTest(file=name, modal=m):
                    self.assertGreaterEqual(count(m, n), count(m, b))

    def test_only_keeps_its_scope(self):
        c, d = prose(new_raw("conclusion")), prose(new_raw("discussion"))
        self.assertRegex(c, r"detects a split view only if one client receives both signed tree heads")
        self.assertRegex(d, r"The X25519 library erases the ephemeral X25519 secret\. TMCP erases no other session secret\.")
        self.assertRegex(d, r"stay in memory without erasure")
        self.assertRegex(prose(new_raw("ledger")), r"The design gives safety only and has no view change")

    # AC4 hand-checks: a stronger claim is a meaning change.
    def test_conclusion_neutrality_claim_not_strengthened(self):
        c = prose(new_raw("conclusion"))
        self.assertNotRegex(c, r"(?i)gives neutrality", "'helps with neutrality' became a stronger claim")
        self.assertRegex(c, r"The ledger helps with neutrality")

    def test_translog_baseline_not_upgraded_to_full_rfc6962(self):
        # base: "a transparency log in the style of RFC 6962". The baseline uses RFC 6962 Merkle
        # trees and RFC 9162 consistency proofs (spec 7, 8) and no SCTs, so "follows" is stronger.
        self.assertNotRegex(prose(new_raw("ledger")), r"transparency log that follows RFC 6962")


# ---------------------------------------------------------------- AC2 ste_check and allow-list
class TestSteCheck(unittest.TestCase):
    def test_ste_check_passes_on_the_three_files(self):
        allow = ste.load_allow(str(ALLOW_PATH))
        for name in FILES:
            with self.subTest(file=name):
                bad, n = ste.check_text(new_raw(name), name, allow)
                self.assertEqual(bad, [])
                self.assertGreater(n, 0)

    def test_allow_entries_have_reasons_and_match_their_section(self):
        blocks = allow_blocks()
        for name in FILES:
            self.assertIn(name, blocks, f"no '# == {name} ==' block")
            cleaned = ste.clean(new_raw(name))
            for line in blocks[name]:
                with self.subTest(file=name, entry=line):
                    head, sep, reason = line.partition("#")
                    self.assertTrue(sep and reason.strip(), "entry has no reason")
                    rule, _, phrase = head.strip().partition(" ")
                    self.assertIn(rule, ste.RULES)
                    self.assertTrue(phrase.strip())
                    self.assertRegex(cleaned, ste._phrase_re(phrase.strip()), "allow entry matches no text")

    def test_allow_list_rejects_entry_without_reason(self):
        tmp = ROOT / ".ste_s1_allow_tmp.txt"
        try:
            tmp.write_text("ing conflicting final headers\n", encoding="utf-8")
            with self.assertRaises(ste.AllowError):
                ste.load_allow(str(tmp))
        finally:
            tmp.unlink(missing_ok=True)

    def test_unallowed_passive_is_still_flagged(self):
        bad, _ = ste.check_text("A bad consistency proof is rejected by the client.\n", "x", {})
        self.assertTrue(bad)


# ---------------------------------------------------------------- AC3 pinned new wording + agents
class TestPinnedWording(unittest.TestCase):
    PINS = {
        "ledger": (
            r"The design has no key rotation, and it fixes the validator keys at genesis\.",
            r"A faulty proposer stalls its height\. Proposals carry no signature, so any party that splits the honest votes also stalls the height\.",
            r"It applies a Revoke at any height, once the header is final, the block includes the transaction and the signature is valid\.",
            r"The log client rejects a bad consistency proof without attribution, because the proof is unsigned\.",
            r"The log client rejects a smaller head, and it rejects a split view at another size without evidence\.",
            r"The baseline does not protect two isolated clients, which is the same limit as for the ledger client with f\+1 double signers\.",
            r"A proposer can delay a transaction if the proposer omits the transaction from its block\.",
            r"The ledger does not identify other faults, such as a proposer that stalls\.",
        ),
        "discussion": (
            r"The transparency log baseline has no gossip, so it does not protect two isolated clients\.",
            r"The client rejects a bad consistency proof but cannot attribute it to the operator, because the proof is unsigned\. The log client checks no time\.",
            r"The X25519 library erases the ephemeral X25519 secret\. TMCP erases no other session secret\.",
            r"We measure time in one process on one machine, and Section REF reports it\.",
            r"The symbolic proofs do not cover time windows or Merkle paths, but Rust tests check both\.",
            r"We did not test interoperability with the official MCP SDKs, and TMCP adds a top-level tmcp member to each message\.",
        ),
        "conclusion": (
            r"With at most f faulty validators the quorum prevents two conflicting final headers, but with f\+1 double signers a client with both detects the equivocation\.",
            r"A stateful transparency log detects a split view only if one client receives both signed tree heads of the same size\.",
            r"names double signers, but does not help with per-message security\.",
            r"Future work: multi-hop delegation, a view change and consent-prompt user studies\.",
        ),
    }

    def test_new_wording_is_pinned(self):
        for name, pins in self.PINS.items():
            p = prose(new_raw(name))
            for pat in pins:
                with self.subTest(file=name, pin=pat[:50]):
                    self.assertRegex(p, pat)

    def test_old_passive_wording_is_gone(self):
        old = {
            "ledger": (r"bad consistency proof is rejected", r"smaller head is rejected",
                       r"isolated clients are not protected", r"the transaction is included",
                       r"by leaving it out", r"keys are fixed at genesis"),
            "discussion": (r"isolated clients are not protected", r"cannot be attributed",
                           r"secret is erased, by its library", r"Timing runs"),
        }
        for name, pats in old.items():
            p = prose(new_raw(name))
            for pat in pats:
                with self.subTest(file=name, old=pat):
                    self.assertNotRegex(p, pat)

    def test_translog_rejections_are_by_the_stateful_client(self):
        # spec 8: TransLogClient.ingest returns BadConsistency / StaleHead; Fork evidence only for
        # two operator-signed heads of one size; a bad consistency proof is not attributed.
        s8 = SPEC.read_text(encoding="utf-8")
        self.assertIn("`TransLogClient.ingest` checks, in order", s8)
        self.assertRegex(s8, r"else `BadConsistency`\. The ingest is rejected[^.]*nothing is attributed, because a consistency proof is unsigned")
        self.assertRegex(s8, r"smaller size: `StaleHead`")
        self.assertRegex(s8, r"a view at another size is rejected \(`BadConsistency` or `StaleHead`\) without evidence")
        self.assertRegex(s8, r"two isolated clients accept")
        rs = TRANSLOG.read_text(encoding="utf-8")
        self.assertRegex(rs, r"impl TransLogClient")
        self.assertIn("return Err(TransLogError::BadConsistency);", rs)
        self.assertRegex(rs, r"return Err\(TransLogError::StaleHead \{")

    def test_x25519_erasure_agent_is_x25519_dalek(self):
        s = SPEC.read_text(encoding="utf-8")
        self.assertIn("The ephemeral X25519 secret is an `x25519_dalek::StaticSecret`, which that crate zeroizes on drop.", s)
        self.assertIn("are not erased either", s)
        src = CRYPTO.read_text(encoding="utf-8")
        self.assertIn("pub use x25519_dalek::StaticSecret;", src)
        self.assertRegex(src, r"fn x25519_keypair[^{]*\{\s*let s = StaticSecret::random_from_rng")

    def test_revoke_inclusion_agent_is_the_block(self):
        self.assertIn("Revoke: applied at any height once its header is final, the tx is included and the signature is valid.",
                      SPEC.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- AC5 shape limits
class TestShape(unittest.TestCase):
    def test_no_paragraph_over_six_sentences(self):
        for name in FILES:
            raw = new_raw(name)
            with self.subTest(file=name):
                self.assertEqual(ste._paragraph_findings(raw, ste.clean(raw)), [])

    def test_paragraph_limit_boundary(self):
        six = " ".join(["One word here."] * 6) + "\n"
        seven = " ".join(["One word here."] * 7) + "\n"
        self.assertEqual(ste._paragraph_findings(six, ste.clean(six)), [])
        self.assertTrue(ste._paragraph_findings(seven, ste.clean(seven)))

    def test_no_semicolon_in_prose(self):
        for name in FILES:
            with self.subTest(file=name):
                self.assertNotIn(";", ste.clean(new_raw(name)))

    def test_conclusion_word_and_sentence_limits(self):
        c = new_raw("conclusion")
        n = len(re.findall(r"[A-Za-z0-9][\w'/-]*", prose(c)))
        self.assertGreater(n, 0)
        self.assertLessEqual(n, CONCLUSION_MAX_WORDS)
        s = sentences(c)
        self.assertGreaterEqual(len(s), 1)
        self.assertLessEqual(len(s), CONCLUSION_MAX_SENTENCES, s)

    def test_conclusion_split_view_sentences_with_math_within_25_words(self):
        cleaned_no_math = strip_comments(new_raw("conclusion"))
        hits = [s for s in re.split(r"(?<=\.)\s+", cleaned_no_math)
                if re.search(r"split view|conflicting final headers|equivocation", s)]
        self.assertTrue(hits)
        for s in hits:
            with self.subTest(sentence=s[:60]):
                self.assertLessEqual(words_with_math(s), ste.LIMIT)


if __name__ == "__main__":
    unittest.main()
