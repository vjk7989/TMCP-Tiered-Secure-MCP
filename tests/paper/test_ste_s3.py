"""STE-S3 tests: ASD-STE100 rewrite of eval.tex, impl.tex and background.tex (stdlib only).

Run from the worktree root: python -I -m pytest tests/paper/test_ste_s3.py -q

The base text is `git show db07aa4:paper/sections/<file>`. The rewrite must keep
every number, \\cite key, \\ref, \\label, \\texttt identifier, table cell and qualifier,
keep each number of eval.tex in its `% from` group, pass scripts/ste_check.py, keep
the allow-list entries of these sections live, and keep the new claim sentences.
"""

import importlib.util
import re
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECTIONS = ROOT / "paper" / "sections"
SCRIPT = ROOT / "scripts" / "ste_check.py"
ALLOW = ROOT / "scripts" / "ste_allow.txt"
BASE_REF = "db07aa4"  # ste-rewrite when the developer branches were cut
FILES = ["eval.tex", "impl.tex", "background.tex"]
BLOCK = {"eval.tex": "eval", "impl.tex": "impl", "background.tex": "background"}

QUALIFIERS = [
    "not", "no", "only", "at most", "at least", "every", "each", "except",
    "unless", "if", "until", "about", r"estimat\w*", "upper bound",
]
# qualifier drops checked by hand: {(file, qualifier): reason}. Empty: no drop is allowed.
DROPS = {}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


STE = load("ste_check_s3", SCRIPT)
EVAL_T = load("test_eval_s3", ROOT / "tests" / "paper" / "test_eval.py")


def base(name):
    r = subprocess.run(
        ["git", "show", "%s:paper/sections/%s" % (BASE_REF, name)],
        cwd=ROOT, capture_output=True, encoding="utf-8",
    )
    if r.returncode != 0:
        raise AssertionError("git show %s:%s failed: %s" % (BASE_REF, name, r.stderr))
    return r.stdout.replace("\r\n", "\n")


ALLOW050 = load("adr050_allow_s3", ROOT / "tests" / "paper" / "adr050_allow.py")


def new(name):
    # ADR-050: paper-writing guide. The moved figures, pointer and narrative sentences and
    # pgfplots style arguments listed in adr050_allow are taken out; any other change fails.
    text = (SECTIONS / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    return ALLOW050.restore(name.removesuffix(".tex"), text)


def no_comments(text):
    return re.sub(r"(?<!\\)%[^\n]*", "", text)


def flat(text):
    """One line of prose: comments removed, all whitespace runs as one space."""
    return " ".join(no_comments(text).split())


def cite_keys(text):
    keys = []
    for m in re.finditer(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", no_comments(text)):
        keys += [k.strip() for k in m.group(1).split(",") if k.strip()]
    return Counter(keys)


def cmd_args(cmd, text):
    return Counter(re.findall(r"\\%s\*?\{([^}]*)\}" % cmd, no_comments(text)))


def numbers(text):
    return Counter(re.findall(r"\d+(?:\.\d+)?", no_comments(text)))


def env_bodies(text):
    return [m.group(0) for m in re.finditer(
        r"\\begin\{(table\*?|tabular\*?|figure\*?)\}.*?\\end\{\1\}", text, re.S)]


def qualifier_count(text, q):
    return len(re.findall(r"\b%s\b" % q, flat(text), re.I))


def paragraph_sizes(text):
    """Sentence count of each prose paragraph (blank-line split of the STE-cleaned text)."""
    cleaned = STE.clean(text)
    out = []
    for seg in re.split(r"\n[ \t]*\n|" + STE.BREAK, cleaned):
        n = sum(1 for _, s in STE.sentences(seg) if STE.count_words(s))
        if n:
            out.append(n)
    return out


def allow_block(block):
    """Return [(rule, phrase, reason)] of the `# == block ==` section of ste_allow.txt."""
    out, cur = [], None
    for line in ALLOW.read_text(encoding="utf-8").splitlines():
        m = re.match(r"#\s*==\s*(\S+)\s*==", line)
        if m:
            cur = m.group(1)
            continue
        if cur != block or not line.strip() or line.lstrip().startswith("#"):
            continue
        entry, _, reason = line.partition("#")
        rule, _, phrase = entry.strip().partition(" ")
        out.append((rule, phrase.strip(), reason.strip()))
    return out


class HelperEdges(unittest.TestCase):
    """The helpers must not pass vacuously."""

    def test_paragraph_sizes_empty_input(self):
        self.assertEqual(paragraph_sizes(""), [])

    def test_paragraph_sizes_boundary_six_and_seven(self):
        six = " ".join(["The tool runs."] * 6)
        seven = " ".join(["The tool runs."] * 7)
        self.assertEqual(paragraph_sizes(six), [6])
        self.assertEqual(paragraph_sizes(seven), [7])
        self.assertEqual(paragraph_sizes(six + "\n\n" + six), [6, 6])

    def test_numbers_and_cites_count_repeats(self):
        t = "We use 2 and 2.5~\\cite{a,b} and~\\cite{a}. % 99 in a comment"
        self.assertEqual(numbers(t), Counter({"2": 1, "2.5": 1}))
        self.assertEqual(cite_keys(t), Counter({"a": 2, "b": 1}))

    def test_qualifier_count_word_boundary(self):
        self.assertEqual(qualifier_count("note nothing not knot", "not"), 1)
        self.assertEqual(qualifier_count("an estimate, estimated", r"estimat\w*"), 2)

    def test_base_ref_missing_fails_loudly(self):
        r = subprocess.run(["git", "show", "no-such-ref-s3:paper/sections/eval.tex"],
                           cwd=ROOT, capture_output=True, encoding="utf-8")
        self.assertNotEqual(r.returncode, 0)


class MeaningPreserved(unittest.TestCase):
    """AC1: per file, the meaning-bearing tokens equal those of the base."""

    def test_numbers_equal(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertEqual(numbers(new(f)), numbers(base(f)))

    def test_cite_keys_equal(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertEqual(cite_keys(new(f)), cite_keys(base(f)))

    def test_ref_label_texttt_equal(self):
        for f in FILES:
            for cmd in ("ref", "label", "texttt"):
                with self.subTest(file=f, cmd=cmd):
                    self.assertEqual(cmd_args(cmd, new(f)), cmd_args(cmd, base(f)))

    def test_table_and_figure_blocks_unchanged(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertEqual(env_bodies(new(f)), env_bodies(base(f)))

    def test_comments_unchanged(self):
        for f in FILES:
            with self.subTest(file=f):
                com = lambda t: [l.strip() for l in t.splitlines() if l.lstrip().startswith("%")]
                self.assertEqual(com(new(f)), com(base(f)))

    def test_qualifiers_do_not_disappear(self):
        for f in FILES:
            for q in QUALIFIERS:
                with self.subTest(file=f, qualifier=q):
                    old, now = qualifier_count(base(f), q), qualifier_count(new(f), q)
                    if now < old:
                        self.assertIn((f, q), DROPS, "%s: %r %d -> %d" % (f, q, old, now))

    def test_impl_prose_is_unchanged_except_paragraph_breaks(self):
        self.assertEqual(flat(new("impl.tex")), flat(base("impl.tex")))

    def test_only_keeps_its_object(self):
        # "only" stays bound to the same claim in each file
        e, b = flat(new("eval.tex")), flat(new("background.tex"))
        self.assertIn("so only three of the $N+2$ transaction-root computations are on the critical path", e)
        self.assertIn("reports a fork with evidence only to a client that holds two operator-signed heads of the same size", e)
        self.assertIn("the secret stays at A only because the scripted user denies", e)
        self.assertIn("With $f+1$ double signers, the ledger only detects the split.", e)
        self.assertIn("TMCP takes only its quorum rule: a block is final with $2f+1$ validator signatures.", b)


class EvalFromGroups(unittest.TestCase):
    """AC2: each prose number of eval.tex stays inside its `% from` group."""

    def groups(self, text):
        out = []
        for lines, srcs in EVAL_T.prose_groups(text):
            nums = Counter(n for l in lines for n in EVAL_T.numbers(l))
            out.append((tuple(srcs), nums))
        return out

    def test_group_sources_and_numbers_equal_base(self):
        old, now = self.groups(base("eval.tex")), self.groups(new("eval.tex"))
        self.assertEqual([s for s, _ in now], [s for s, _ in old])
        for (src, n_new), (_, n_old) in zip(now, old):
            with self.subTest(sources=src):
                self.assertEqual(n_new, n_old)

    def test_every_digit_group_has_a_source(self):
        for lines, srcs in EVAL_T.prose_groups(new("eval.tex")):
            nums = [n for l in lines for n in EVAL_T.numbers(l)]
            if nums:
                with self.subTest(first=lines[0][:60]):
                    self.assertTrue(srcs, "numbers %s have no %% from line" % nums)


class SteCheckAndAllowList(unittest.TestCase):
    """AC3: ste_check passes and the section allow entries are live and explained."""

    def test_ste_check_passes(self):
        r = subprocess.run(
            [sys.executable, "-I", str(SCRIPT)] + [str(SECTIONS / f) for f in FILES],
            cwd=ROOT, capture_output=True, encoding="utf-8",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_allow_entries_have_reason_and_match_their_section(self):
        for f in FILES:
            text = new(f)
            words = STE._word_text(STE.clean(text), STE._captions(text))
            for rule, phrase, reason in allow_block(BLOCK[f]):
                with self.subTest(file=f, entry=phrase):
                    self.assertIn(rule, STE.RULES)
                    self.assertTrue(phrase)
                    self.assertGreaterEqual(len(reason.split()), 3, "reason too short: %r" % reason)
                    self.assertTrue(STE._phrase_re(phrase).search(words), "stale entry %r" % phrase)

    def test_expected_entries_present(self):
        self.assertIn(("passive", "is flagged"), [(r, p) for r, p, _ in allow_block("eval")])
        bg = [(r, p) for r, p, _ in allow_block("background")]
        for e in [("ing", "sampling"), ("ing", "self-certifying server identifiers"),
                  ("ing", "taint tracking"), ("ing", "witness cosigning"),
                  ("phrasal", "anchors a log in")]:
            self.assertIn(e, bg)
        self.assertEqual(allow_block("impl"), [])

    def test_allow_block_parser_empty_block(self):
        self.assertEqual(allow_block("no-such-block"), [])


class NewWordingPinned(unittest.TestCase):
    """AC4: the new wording of each changed claim sentence."""

    EVAL = [
        "Each figure comes from a single benchmark session. We did not measure the variance between sessions.",
        "The tests do not simulate the network, and we assume, but do not measure, that finality over a network adds about two round-trip times, $2\\cdot\\mathrm{RTT}$.",
        "The tests do not measure the time to serialize a message or to process it.",
        "Both timed regions cover the write side, from signed transactions to a committed, signed head.",
        "The tests time client ingest separately.",
        "The ledger path checks each transaction signature once for each validator vote and once more at append.",
        "The transparency log checks it once.",
        "The test gives the proof to the fresh ledger client as a parsed structure.",
        "The client checks the $N$ vote signatures, the inclusion path and the transaction signature.",
        "These times are an upper bound on the cost of the quorum in this implementation.",
        "The compute time in Figure~\\ref{fig:ledger-eval} is a pessimistic estimate of the critical-path compute for this implementation.",
    ]
    BACKGROUND = [
        "MCPS adds nonce and timestamp replay protection with transcript binding against downgrade, and trust levels L0--L4~\\cite{sharif2026mcps}.",
        "Clients detect this only if they compare tree heads (gossip) or trust witnesses that check consistency and cosign the head.",
        "A permissioned Byzantine fault-tolerant (BFT) ledger~\\cite{castro1999pbft,buchman2018tendermint} uses $N = 3f+1$ validators.",
        "TMCP takes only its quorum rule: a block is final with $2f+1$ validator signatures.",
        "This removes the single log operator, but not the certificate issuer, and it adds latency.",
        "CONIKS clients detect equivocation when they compare signed roots~\\cite{melara2015coniks}.",
        "BFT forensics identifies malicious replicas after a safety violation~\\cite{sheng2021forensics}.",
        "TMCP evidence also names double signers.",
        "The TMCP anchor is a quorum-signed log of this family, applied to MCP tool records and revocations.",
        "The LITE tier follows AttestMCP and the FULL tier follows SMCP.",
        "Both tiers add tool-record pins, and FULL adds the MCPShield taint check.",
    ]
    GONE = {
        "eval.tex": [
            "without measuring it",
            "Serialization and message handling are not measured.",
            "client ingest is timed separately",
            "the proof is passed as a parsed structure",
            "A view of another size is refused without evidence.",
        ],
        "background.tex": [
            "It adds nonce and timestamp",
            "only by comparing tree heads",
            "by trusting witnesses",
        ],
    }

    def test_eval_sentences(self):
        t = flat(new("eval.tex"))
        for s in self.EVAL:
            with self.subTest(s=s[:50]):
                self.assertIn(s, t)

    def test_background_sentences(self):
        t = flat(new("background.tex"))
        for s in self.BACKGROUND:
            with self.subTest(s=s[:50]):
                self.assertIn(s, t)

    def test_old_wording_gone(self):
        for f, olds in self.GONE.items():
            t = flat(new(f))
            for s in olds:
                with self.subTest(file=f, old=s):
                    self.assertNotIn(s, t)

    def test_size_rejection_names_the_client(self):
        # docs/spec.md (TransLogClient.ingest head rule, and the L1 note under the
        # threat table): the stateful CLIENT rejects a view at another size
        # (BadConsistency or StaleHead) without evidence. The log operator rejects nothing.
        t = flat(new("eval.tex"))
        m = re.search(r"[^.]*\banother size\b[^.]*\.", t)
        self.assertIsNotNone(m, "the size-rejection sentence is missing")
        s = m.group(0).strip()
        self.assertNotRegex(s, r"\b[Ll]og rejects\b", "wrong agent: " + s)
        self.assertRegex(s, r"\bclient\b[^.]*\breject\w*\b[^.]*\bno evidence\b", s)


class ParagraphsAndSemicolons(unittest.TestCase):
    """AC5: no paragraph over 6 sentences, no semicolon in prose."""

    def test_paragraphs_at_most_six_sentences(self):
        for f in FILES:
            with self.subTest(file=f):
                sizes = paragraph_sizes(new(f))
                self.assertTrue(sizes)
                self.assertLessEqual(max(sizes), STE.MAX_SENTENCES, sizes)

    def test_no_semicolon_in_prose(self):
        for f in FILES:
            with self.subTest(file=f):
                cleaned = STE.clean(new(f))
                lines = [l.strip() for l in cleaned.splitlines() if ";" in l]
                self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main()
