"""STE-S2 tests: ASD-STE100 rewrite of formal.tex, threat.tex and the abstract (stdlib only).

Run: python -I tests/paper/test_ste_s2.py -v

The base is `git show db07aa4:<file>`. Each rewritten file must keep the meaning of
the base: numbers, \\cite, \\ref, \\label, \\texttt, table cells and qualifier words.
Hand-checked agent changes are pinned against docs/spec.md, proofs/*.pv and attacks.csv.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
SECTIONS_DIR = PAPER / "sections"
FORMAL = SECTIONS_DIR / "formal.tex"
THREAT = SECTIONS_DIR / "threat.tex"
LEDGER = SECTIONS_DIR / "ledger.tex"
MAIN = PAPER / "main.tex"
SPEC = ROOT / "docs" / "spec.md"
PROOFS = ROOT / "proofs"
MUTANTS = PROOFS / "mutants"
ATTACKS = PAPER / "data" / "attacks.csv"
STE = ROOT / "scripts" / "ste_check.py"
ALLOW = ROOT / "scripts" / "ste_allow.txt"
BASE_REF = "db07aa4"  # ste-rewrite when the developer branches were cut
S2_REF = "6070afe"  # the S2 commit: formal, threat and abstract rewrite on top of BASE_REF
TMP_BASE = Path("G:/pavii-ade/.cache/tmp/papertests")

QUALIFIERS = ["not", "no", "only", "at most", "at least", "every", "each", "except",
              "unless", "if", "until", "about", "upper bound"]
# Hand-checked qualifier drops: (file, word) -> number of dropped occurrences.
# threat.tex: "proposals are not signed" -> "proposals carry no signature" (the "not"
# becomes "no", same negation; test_qualifier_not_moved_to_no pins the pair).
ALLOWED_DROPS = {("threat.tex", "not"): 1}


def read(p):
    return Path(p).read_text(encoding="utf-8")


def _load_allow050():
    spec = importlib.util.spec_from_file_location(
        "adr050_allow_s2", Path(__file__).resolve().parent / "adr050_allow.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ALLOW050 = _load_allow050()  # ADR-050: paper-writing guide (listed allowance)


def base(rel, ref=BASE_REF):
    """File content at ref (default: the base ref), or None when git or the ref is missing."""
    try:
        r = subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=ROOT,
                           capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.decode("utf-8")


def strip_comments(text):
    """Drop LaTeX % comments (an escaped \\% stays)."""
    return re.sub(r"(?<!\\)((?:\\\\)*)%[^\n]*", r"\1", text)


def balanced(text, start):
    """Index after the brace group that opens at text[start] == '{'."""
    depth = 0
    for i in range(start, len(text)):
        c = text[i]
        if c == "\\":
            continue
        if c == "{" and (i == 0 or text[i - 1] != "\\"):
            depth += 1
        elif c == "}" and (i == 0 or text[i - 1] != "\\"):
            depth -= 1
            if depth == 0:
                return i + 1
    raise ValueError("unbalanced braces")


def args_of(text, cmd):
    """Contents of every \\cmd{...} (balanced braces)."""
    out = []
    for m in re.finditer(r"\\" + cmd + r"\*?(?:\[[^\]]*\])?(?=\{)", text):
        s = m.end()
        out.append(text[s + 1:balanced(text, s) - 1])
    return out


def drop_captions(text):
    out, pos = [], 0
    for m in re.finditer(r"\\caption(?=\{)", text):
        out.append(text[pos:m.start()])
        pos = balanced(text, m.end())
    out.append(text[pos:])
    return "".join(out)


def tables(text):
    return [m.group(0) for m in re.finditer(r"\\begin\{(table\*?)\}.*?\\end\{\1\}", text, re.S)]


def table_cells(text):
    cells = []
    for m in re.finditer(r"\\begin\{(tabular\*?)\}.*?\\end\{\1\}", text, re.S):
        for row in re.split(r"\\\\", m.group(0)):
            cells += [c.strip() for c in row.split("&")]
    return Counter(cells)


def numbers(text):
    return Counter(re.findall(r"\d+(?:\.\d+)?", text))


def cite_keys(text):
    keys = []
    for a in args_of(text, r"cite[a-zA-Z]*"):
        keys += [k.strip() for k in a.split(",")]
    return Counter(keys)


def qualifier_counts(text):
    t = strip_comments(text)
    out = {}
    for q in QUALIFIERS:
        rx = r"(?<![\w-])" + r"\s+".join(q.split()) + r"(?![\w-])"
        out[q] = len(re.findall(rx, t, re.I))
    return out


def abstract(text):
    m = re.search(r"\\begin\{abstract\}\n(.*?)\\end\{abstract\}", text, re.S)
    return m.group(1) if m else None


def acknowledgment(text):
    # ADR-048: named-only appendix: the acknowledgment text ends before the appendix conditional
    m = re.search(r"\\section\*\{Acknowledgment\}.*?(?=\\ifdefined\\named\\input\{sections/appendix\}|\\bibliographystyle|\\end\{document\})",
                  text, re.S)
    return m.group(0) if m else None


def prose(text):
    """Comments, math and tabular bodies removed; captions and running text kept."""
    t = strip_comments(text)
    t = re.sub(r"\\begin\{(tabular\*?)\}.*?\\end\{\1\}", " ", t, flags=re.S)
    t = re.sub(r"(?<!\\)\$.*?(?<!\\)\$", " ", t, flags=re.S)
    return t


def flat(text):
    return " ".join(strip_comments(text).split())


def load_ste():
    spec = importlib.util.spec_from_file_location("ste_check_s2", STE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def allow_blocks(text):
    """{block name: [raw entry lines]} from ste_allow.txt."""
    blocks, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"#\s*==\s*(\w+)\s*==", line.strip())
        if m:
            cur = m.group(1)
            blocks[cur] = []
            continue
        if cur and line.strip() and not line.strip().startswith("#"):
            blocks[cur].append(line.strip())
    return blocks


FILES = {
    "formal.tex": ("paper/sections/formal.tex", FORMAL),
    "threat.tex": ("paper/sections/threat.tex", THREAT),
}


class BaseCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = {k: base(rel) for k, (rel, _) in FILES.items()}
        cls.new = {k: read(p) for k, (_, p) in FILES.items()}
        cls.base_main = base("paper/main.tex")
        cls.main = read(MAIN)
        if None in cls.base.values() or cls.base_main is None:
            raise unittest.SkipTest(f"git ref {BASE_REF} not available")
        cls.base_abs = abstract(cls.base_main)
        cls.abs = abstract(cls.main)
        cls.cmp = dict(cls.base)
        cls.cur = dict(cls.new)
        cls.cmp["abstract"] = cls.base_abs
        cls.cur["abstract"] = cls.abs


class TestMeaningPreserved(BaseCase):
    """AC1: multisets of facts equal the base, per file."""

    def each(self, fn):
        for name in self.cmp:
            with self.subTest(file=name):
                self.assertEqual(fn(strip_comments(self.cur[name])), fn(strip_comments(self.cmp[name])))

    def test_numbers_equal(self):
        self.each(numbers)

    def test_cite_keys_equal(self):
        self.each(cite_keys)

    def test_refs_equal(self):
        self.each(lambda t: Counter(args_of(t, "ref")))

    def test_labels_equal(self):
        self.each(lambda t: Counter(args_of(t, "label")))

    def test_texttt_equal(self):
        self.each(lambda t: Counter(args_of(t, "texttt")))

    def test_table_cells_equal(self):
        self.each(table_cells)

    def test_tables_byte_identical_except_caption(self):
        for name in ("formal.tex", "threat.tex"):
            with self.subTest(file=name):
                b = [drop_captions(x) for x in tables(self.base[name])]
                n = [drop_captions(x) for x in tables(self.new[name])]
                self.assertTrue(b, "base has no table: extractor broken")
                self.assertEqual(n, b)

    def test_caption_facts_equal(self):
        for name in ("formal.tex", "threat.tex"):
            with self.subTest(file=name):
                cb = " ".join(args_of(self.base[name], "caption"))
                cn = " ".join(args_of(self.new[name], "caption"))
                self.assertEqual(numbers(cn), numbers(cb))
                self.assertEqual(qualifier_counts(cn), qualifier_counts(cb))
                # Scenario ids and outcome labels stay in the captions.
                ids = lambda t: Counter(re.findall(r"\b(?:A\d+b?|L\d+b?)\b", t))
                self.assertEqual(ids(cn), ids(cb))

    def test_qualifiers_do_not_drop(self):
        for name in self.cmp:
            qb, qn = qualifier_counts(self.cmp[name]), qualifier_counts(self.cur[name])
            for q in QUALIFIERS:
                with self.subTest(file=name, word=q):
                    drop = qb[q] - qn[q]
                    self.assertLessEqual(drop, ALLOWED_DROPS.get((name, q), 0),
                                         f"{name}: '{q}' {qb[q]} -> {qn[q]}")

    def test_pinned_drops_are_real(self):
        # A pinned drop that no longer happens must be removed from ALLOWED_DROPS.
        for (name, q), n in ALLOWED_DROPS.items():
            with self.subTest(file=name, word=q):
                self.assertEqual(qualifier_counts(self.cmp[name])[q] - qualifier_counts(self.cur[name])[q], n)

    def test_qualifier_not_moved_to_no(self):
        b, n = flat(self.base["threat.tex"]), flat(self.new["threat.tex"])
        self.assertIn("proposals are not signed, so any party can stall a height", b)
        self.assertIn("proposals carry no signature, so any party can stall a height", n)
        self.assertEqual(qualifier_counts(n)["no"] - qualifier_counts(b)["no"], 1)

    def test_only_keeps_scope(self):
        n = flat(self.new["formal.tex"])
        for s in ("Only the agent certificate part has a symbolic witness.",
                  "We claim the key derivation binding only as a computational safeguard.",
                  "The revoked-implies-not-accepted query checks only the client's own comparison.",
                  "authenticates client-to-server messages only from honest clients"):
            with self.subTest(s=s):
                self.assertIn(s, n)
        self.assertIn("only detect a split view", flat(self.abs))

    def test_empty_extractors_on_empty_input(self):
        self.assertEqual(numbers(""), Counter())
        self.assertEqual(cite_keys(""), Counter())
        self.assertEqual(table_cells(""), Counter())
        self.assertEqual(tables(""), [])
        self.assertIsNone(abstract(""))
        self.assertIsNone(acknowledgment(""))
        self.assertEqual(set(qualifier_counts("").values()), {0})

    def test_qualifier_counter_boundaries(self):
        q = qualifier_counts("Nothing, notary, no-op, knot. not NOT at  most\nat least. Each everyone")
        self.assertEqual(q["not"], 2)
        self.assertEqual(q["no"], 0)
        self.assertEqual(q["at most"], 1)
        self.assertEqual(q["at least"], 1)
        self.assertEqual(q["each"], 1)
        self.assertEqual(q["every"], 0)
        self.assertEqual(qualifier_counts("% not only\n\\% only")["only"], 1)


class TestAbstractAndMain(BaseCase):
    """AC1: abstract words unchanged, <= 200 words; ack and rest of main.tex unchanged."""

    def test_abstract_found(self):
        self.assertIsNotNone(self.base_abs)
        self.assertIsNotNone(self.abs)

    def test_abstract_same_words(self):
        self.assertEqual(self.abs.split(), self.base_abs.split())

    def test_abstract_only_blank_lines_added(self):
        nonblank = [ln for ln in self.abs.split("\n") if ln.strip()]
        self.assertEqual(nonblank, [ln for ln in self.base_abs.split("\n") if ln.strip()])
        self.assertEqual(self.abs.replace("\n\n", "\n"), self.base_abs)

    def test_abstract_word_limit(self):
        ste = load_ste()
        n = ste.count_words(ste.clean(self.abs))
        self.assertGreater(n, 0)
        self.assertLessEqual(n, 200)
        self.assertLessEqual(len(self.abs.split()), 200)

    def test_abstract_paragraphs(self):
        paras = [p for p in re.split(r"\n[ \t]*\n", self.abs) if p.strip()]
        self.assertEqual(len(paras), 3)
        for p in paras:
            with self.subTest(p=p[:40]):
                self.assertLessEqual(len([ln for ln in p.split("\n") if ln.strip()]), 6)

    def test_acknowledgment_byte_identical(self):
        a, b = acknowledgment(self.main), acknowledgment(self.base_main)
        self.assertIsNotNone(b)
        self.assertEqual(a, b)

    def test_nothing_else_changed_in_main(self):
        # ADR-048: named-only appendix: exactly this one line may be added
        added = "\\ifdefined\\named\\input{sections/appendix}\\fi\n"
        self.assertEqual(self.main.count(added), 1)
        restored = self.main.replace(added, "", 1).replace(self.abs, self.base_abs, 1)
        # ADR-050: paper-writing guide. The sans font line and the colour-code block are
        # added once, as listed in adr050_allow.MAIN_ADDED; any other change still fails.
        restored = ALLOW050.restore_main(restored)
        self.assertEqual(restored, self.base_main)


class TestProVerifFacts(BaseCase):
    """AC2: query names, mutant names and counts unchanged."""

    def test_count_phrases_kept(self):
        f = flat(self.new["formal.tex"])
        for s in ("The 22 queries form 15 rows.", "All 41 mutants falsify their targeted query.",
                  "LITE has 16 mutants, FULL has 17 and revocation has 8.",
                  "Five further FULL mutants leave every query true",
                  "This check exposed four weak queries during this work.",
                  "In the revocation model, the attacker holds one of four validators.",
                  "The base model proves quorum 3 with one compromised validator."):
            with self.subTest(s=s):
                self.assertIn(s, f)
        a = flat(self.abs)
        self.assertIn("satisfy all 22 queries", a)
        self.assertIn("Each of 41 targeted mutants falsifies its query.", a)

    def test_count_phrases_match_disk(self):
        counted = [p for p in MUTANTS.glob("*.pv") if not p.name.startswith("vacuous_")]
        self.assertEqual(len(counted), 41)
        by = Counter(p.name.split("_")[0] for p in counted)
        self.assertEqual((by["lite"], by["full"], by["rev"]), (16, 17, 8))
        self.assertEqual(len(list(MUTANTS.glob("vacuous_*.pv"))), 5)

    def test_n_of_m_facts_equal(self):
        rx = r"\b(\w+) of (?:the |all )?(\w+)\b"
        for name in self.cmp:
            with self.subTest(file=name):
                pick = lambda t: Counter(m.group(0) for m in re.finditer(rx, prose(t))
                                         if re.search(r"\d|one|two|three|four|five", m.group(0)))
                self.assertEqual(pick(self.cur[name]), pick(self.cmp[name]))

    def test_mutant_and_query_names_equal(self):
        idents = lambda t: Counter(re.findall(r"\b(?:lite|full|rev|vacuous)_[a-z0-9_]+\b", strip_comments(t)))
        for name in self.cmp:
            with self.subTest(file=name):
                self.assertEqual(idents(self.cur[name]), idents(self.cmp[name]))


class TestSteCheck(BaseCase):
    """AC3: ste_check passes; allow entries have reasons and match their section."""

    def run_ste(self, *paths):
        return subprocess.run([sys.executable, "-I", str(STE), *map(str, paths)],
                              capture_output=True, text=True, encoding="utf-8", timeout=120)

    def test_formal_and_threat_pass(self):
        r = self.run_ste(FORMAL, THREAT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ste_check: OK", r.stdout)

    def test_extracted_abstract_passes(self):
        TMP_BASE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=TMP_BASE) as d:
            p = Path(d) / "abstract.tex"
            p.write_text(self.abs, encoding="utf-8")
            r = self.run_ste(p)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rejects_semicolon_and_long_paragraph(self):
        # Error path: the checker must still fail on what this rewrite removed.
        TMP_BASE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=TMP_BASE) as d:
            p = Path(d) / "bad.tex"
            p.write_text("The model is small; Rust tests cover it.\n\n" + "A b. " * 7 + "\n",
                         encoding="utf-8")
            r = self.run_ste(p)
        self.assertEqual(r.returncode, 1)
        self.assertIn("R-i", r.stdout)
        self.assertIn("R-b: paragraph has 7 sentences", r.stdout)

    def test_allow_entries_have_reasons_and_match(self):
        blocks = allow_blocks(read(ALLOW))
        texts = {"formal": strip_comments(self.new["formal.tex"]),
                 "threat": strip_comments(self.new["threat.tex"]),
                 "abstract": self.abs}
        ste = load_ste()
        for blk, text in texts.items():
            self.assertIn(blk, blocks)
            for line in blocks[blk]:
                with self.subTest(block=blk, entry=line):
                    head, sep, reason = line.partition("#")
                    rule, _, phrase = head.strip().partition(" ")
                    self.assertTrue(sep and reason.strip(), "missing reason")
                    self.assertIn(rule, ste.RULES)
                    self.assertRegex(text, ste._phrase_re(phrase.strip()))

    def test_allow_entries_added(self):
        blocks = allow_blocks(read(ALLOW))
        self.assertEqual(sorted(e.split("#")[0].strip() for e in blocks["formal"]),
                         ["ing mutation testing", "ing tier pinning"])
        self.assertEqual([e.split("#")[0].strip() for e in blocks["threat"]], ["passive is trusted"])
        self.assertEqual([e.split("#")[0].strip() for e in blocks["abstract"]], ["ing tier pinning"])

    def test_other_allow_blocks_unchanged(self):
        # The S2 commit, not the merged file: other sub-tasks legitimately edit other blocks.
        b, s2 = base("scripts/ste_allow.txt"), base("scripts/ste_allow.txt", S2_REF)
        if b is None or s2 is None:
            self.skipTest("no base or S2 allow file")
        nb, nn = allow_blocks(b), allow_blocks(s2)
        self.assertEqual(sorted(nb), sorted(nn))
        for blk in nb:
            if blk in ("formal", "threat", "abstract"):
                continue
            with self.subTest(block=blk):
                self.assertEqual(nn[blk], nb[blk])


class TestPinnedClaims(BaseCase):
    """AC4: new wording of each changed claim, hand-checked against spec and models."""

    def setUp(self):
        self.f = flat(self.new["formal.tex"])
        self.t = flat(self.new["threat.tex"])

    def test_full_binds_context_hash_twice(self):
        self.assertIn("FULL binds the context hash twice, with $\\mathit{sig}_c$ and with the MAC.", self.f)
        self.assertIn("Either one keeps context binding.", self.f)
        full = read(PROOFS / "full.pv")
        # sig_c covers H(ctx) and every MAC covers h(ctx): two bindings in the model.
        self.assertRegex(full, r"sig_c = Sign\(skA, \(tag_fin, H\(\(h, H\(ctx\)\)\)\)\)")
        self.assertRegex(full, r"mac\(k1, \(sid, c2s, n, m, h\(ctx\)\)\)")
        self.assertIn("sig_c binds ctx", read(MUTANTS / "vacuous_mac_no_ctx.pv"))
        self.assertIn("BOTH sig_c", read(MUTANTS / "full_ctx_unbound.pv"))

    def test_full_still_needs_sig_c(self):
        self.assertIn("FULL still needs the signature $\\mathit{sig}_c$ for client-to-server authentication.", self.f)
        spec = read(SPEC)
        self.assertIn("On `tmcp_finish` the server checks `sig_c` under the agent cert key", spec)

    def test_attacker_holds_one_of_four_validators(self):
        self.assertIn("In the revocation model, the attacker holds one of four validators.", self.f)
        rev = read(PROOFS / "revocation.pv")
        self.assertRegex(rev, r"free sk4: bitstring\.")
        self.assertIn("out(c, sk4);", rev)
        self.assertEqual(len(re.findall(r"insert genesis\(pk\(sk\d\)\)", rev)), 4)

    def test_proposals_carry_no_signature(self):
        self.assertIn("Consensus liveness is out of scope: proposals carry no signature, "
                      "so any party can stall a height.", self.t)
        self.assertIn("Proposals carry no signature, so any party that splits the honest votes",
                      flat(read(LEDGER)))
        self.assertIn("a faulty proposer stalls the height", read(SPEC))

    def test_attacker_that_withholds_proofs(self):
        self.assertIn("The model assumes that the client receives the light proof. "
                      "It does not model liveness or an attacker that withholds proofs.", self.f)
        self.assertIn("An attacker that withholds ledger or log proofs delays a revocation", self.t)

    def test_quorum_failure_split(self):
        self.assertIn("A quorum that is not larger than the number of compromised validators fails.", self.f)
        self.assertIn("The mutants with quorum 1 and with three compromised validators falsify", self.f)
        soundness = "event(ClientRevokes(s)) ==> event(IssuerRevoked(s))"
        for stem, quorum, compromised in (("rev_quorum1", 1, 1), ("rev_three_compromised", 3, 3)):
            with self.subTest(mutant=stem):
                head = read(MUTANTS / f"{stem}.pv").split("*)", 1)[0]
                self.assertIn(f"EXPECT-FALSE: {soundness}", head)
                # Both mutants have quorum <= compromised validators, as the sentence says.
                self.assertLessEqual(quorum, compromised)
        self.assertIn("ONE genesis vote", read(MUTANTS / "rev_quorum1.pv"))
        self.assertIn("validators 2, 3 and 4 compromised", read(MUTANTS / "rev_three_compromised.pv"))

    def test_quorum_mutant_sentence_names_property(self):
        # Hand-check: both mutants falsify quorum soundness. After the split, "it" has
        # "A quorum" as its only antecedent; a mutant falsifies a query, not a quorum.
        m = re.search(r"The mutants with quorum 1 and with three compromised validators falsify ([^.]*)\.", self.f)
        self.assertIsNotNone(m)
        self.assertRegex(m.group(1), r"quorum soundness",
                         "pronoun 'it' does not name the falsified property (quorum soundness)")

    def test_quorum_soundness_matters(self):
        self.assertIn("The revoked-implies-not-accepted query checks only the client's own comparison. "
                      "Quorum soundness is the property that matters for revocation.", self.f)
        self.assertIn("The model client does not check the issuer signature. "
                      "The property rests on the validator quorum and the issuer key.", self.f)
        self.assertIn("does not check the issuer signature", read(PROOFS / "revocation.pv").replace("\n   ", " "))

    def test_threat_caption_client_mode(self):
        cap = " ".join(args_of(self.new["threat.tex"], "caption")[0].split())
        self.assertIn("Client mode: strict. The mode is prompt in A3b, A4 and the legacy-reply case of LITE A7.", cap)
        rows = {}
        import csv
        with ATTACKS.open(encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                rows[(r["scenario"], r["tier"])] = r
        self.assertIn("prompt", rows[("A3b", "lite")]["mechanism"])
        self.assertIn("LITE prompt", rows[("A4", "lite")]["mechanism"])
        self.assertIn("legacy answer, Prompt mode", rows[("A7", "lite")]["evidence"])
        # No other scenario row names the prompt mode.
        other = sorted({s for (s, _), r in rows.items() if re.search(r"prompt", r["mechanism"] + r["evidence"], re.I)})
        self.assertEqual(other, ["A3b", "A4", "A7"])

    def test_other_changed_sentences(self):
        for s in ("Five further FULL mutants leave every query true and we do not count them.",
                  "Replay inside one session is not a ProVerif claim. Rust tests cover it.",
                  "The models do not cover the separation of LITE and FULL transcripts under one server key. Rust tests cover it.",
                  "Its transcript omits the other LITE hello fields, the tier and the tool records.",
                  "Each secrecy test encrypts a private value with the session key, and a decryption rule "
                  "lets the attacker open it when it knows the key."):
            with self.subTest(s=s):
                self.assertIn(s, self.f)
        self.assertIn("The attacker controls the network. TMCP does not encrypt payloads, "
                      "so confidentiality comes from the transport.", self.t)

    def test_old_wording_gone(self):
        for s in ("one of four validators is compromised", "withholding attacker", "and are not counted",
                  "The context hash is bound twice", "is still needed", "proposals are not signed",
                  "leaves out", "substantive revocation property"):
            with self.subTest(s=s):
                self.assertNotIn(s, self.f + " " + self.t)


class TestStructure(BaseCase):
    """AC5: <= 6 sentences per paragraph, no semicolons in prose or captions."""

    def test_paragraph_sentence_limit(self):
        ste = load_ste()
        for name in ("formal.tex", "threat.tex", "abstract"):
            with self.subTest(file=name):
                raw = self.cur[name]
                cleaned = ste.clean(raw)
                self.assertEqual(ste._paragraph_findings(raw, cleaned), [])

    def test_paragraph_limit_boundary(self):
        ste = load_ste()
        six, seven = " ".join(["A b."] * 6), " ".join(["A b."] * 7)
        self.assertEqual(ste._paragraph_findings(six, ste.clean(six)), [])
        self.assertEqual(len(ste._paragraph_findings(seven, ste.clean(seven))), 1)

    def test_no_semicolons_in_prose_or_captions(self):
        for name in ("formal.tex", "threat.tex", "abstract"):
            with self.subTest(file=name):
                self.assertNotIn(";", prose(self.cur[name]))
        for name in ("formal.tex", "threat.tex"):
            for cap in args_of(self.new[name], "caption"):
                with self.subTest(file=name, caption=cap[:30]):
                    self.assertNotIn(";", cap)

    def test_base_had_semicolons(self):
        # The check above is not vacuous: the base prose had semicolons.
        self.assertIn(";", prose(self.base["formal.tex"]))
        self.assertIn(";", prose(self.base["threat.tex"]))

    def test_other_suites_pins_present(self):
        # Pins owned by test_discussion.py and test_sections_w2.py on these sections.
        self.assertIn("The weak forms stay in the models and in the counts.", strip_comments(self.new["formal.tex"]))
        self.assertIn(r"\label{tab:threats}", self.new["threat.tex"])
        self.assertEqual(strip_comments(self.new["threat.tex"]).count(r"\label{tab:threats}"), 1)
        self.assertRegex(strip_comments(self.new["threat.tex"]),
                         r"\\caption\{(.*?)\}\s*\\label\{tab:threats\}")

    def test_windows_line_endings_tolerated(self):
        # A CRLF checkout must not change the extracted facts.
        crlf = self.new["formal.tex"].replace("\n", "\r\n")
        self.assertEqual(numbers(crlf), numbers(self.new["formal.tex"]))
        self.assertEqual(Counter(args_of(crlf, "label")), Counter(args_of(self.new["formal.tex"], "label")))


if __name__ == "__main__":
    unittest.main()
