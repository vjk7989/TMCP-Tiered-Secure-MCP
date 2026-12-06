"""W3b ledger-section tests (stdlib only).

Run: python -I tests/paper/test_ledger_section.py -v

Truth: docs/spec.md section 8, ADR-008/009/010/022/024 in
architecture-record-document.md, and the merged code in
crates/tmcp-ledger/src/{tx,chain,block,proof,translog}.rs. Facts are parsed from
those files where practical, so the tests follow the source of truth.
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
LEDGER = SECTIONS_DIR / "ledger.tex"
SPEC = ROOT / "docs" / "spec.md"
ADR = ROOT / "architecture-record-document.md"
SRC = ROOT / "crates" / "tmcp-ledger" / "src"
STE = ROOT / "scripts" / "ste_check.py"
BUILD_SCRIPT = ROOT / "scripts" / "build_paper.sh"
BUILD_LOG = PAPER / "build" / "main.log"
BUILD_AUX = PAPER / "build" / "main.aux"
BUILD_PDF = PAPER / "build" / "main.pdf"
BUILD_TIMEOUT = 600

TX_KINDS = {"RegisterTool", "Revoke", "AnchorAudit"}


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


def ledger_tex():
    return strip_comments(LEDGER.read_text(encoding="utf-8"))


def prose(tex):
    """Body text without floats, headings, labels, refs and cites; keeps math as text."""
    t = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", " ", tex, flags=re.S)
    t = re.sub(r"\\(?:sub)*section\*?\{[^}]*\}", " ", t)
    t = re.sub(r"\\label\{[^}]*\}", " ", t)
    t = re.sub(r"~?\\ref\{[^}]*\}", " REF", t)
    t = re.sub(r"~?\\cite[a-zA-Z]*\{[^}]*\}", " ", t)
    t = re.sub(r"\\text\{([^}]*)\}", r"\1", t)
    t = re.sub(r"\\bmod\b", "mod", t)
    t = re.sub(r"\\(?:texttt|emph|textbf|textit)\{([^}]*)\}", r"\1", t)
    t = t.replace("$", "").replace("~", " ")
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def sentences(tex):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", prose(tex)) if s.strip()]


def find_sentence(sents, *patterns):
    return [s for s in sents if all(re.search(p, s) for p in patterns)]


def list_items(fragment):
    fragment = fragment.rstrip(". ")
    parts = re.split(r",\s*(?:and\s+)?|\s+and\s+", fragment)
    return [p.strip() for p in parts if p.strip()]


def spec_section(n):
    m = re.search(rf"^## {n} .*?(?=^## \d+ |\Z)", SPEC.read_text(encoding="utf-8"), flags=re.S | re.M)
    if not m:
        raise AssertionError(f"spec.md has no section {n}")
    return m.group(0)


def brace_fields(s):
    s = re.sub(r"\[[^\]]*\]", "", s)
    return {m.group(1) for m in re.finditer(r"(?:^|[{,])\s*`?([A-Za-z_]\w*)`?(?=\s*[:,}\[]|\s*$)", s)}


def adr(n):
    m = re.search(
        rf"^## ADR-{n:03d}:.*?(?=^## ADR-|\Z)", ADR.read_text(encoding="utf-8"), flags=re.S | re.M
    )
    if not m:
        raise AssertionError(f"ADR-{n:03d} missing")
    return m.group(0)


def src(name):
    return (SRC / name).read_text(encoding="utf-8")


def code_only(rs):
    """Drop the #[cfg(test)] module so tests cannot satisfy a production-code check."""
    i = rs.find("#[cfg(test)]")
    return rs if i < 0 else rs[:i]


def enum_variants(rs, name):
    m = re.search(rf"pub enum {name}\s*\{{(.*?)\n\}}", rs, flags=re.S)
    if not m:
        raise AssertionError(f"enum {name} not found")
    body = re.sub(r"#\[[^\]]*\]", "", m.group(1))
    body = re.sub(r"//[^\n]*", "", body)
    # Top-level variant names: at depth 0, a capitalised identifier.
    out, depth, tok = [], 0, ""
    for ch in body:
        if ch in "({":
            if depth == 0 and tok.strip():
                out.append(tok.strip())
                tok = ""
            depth += 1
        elif ch in ")}":
            depth -= 1
        elif depth == 0:
            if ch == ",":
                if tok.strip():
                    out.append(tok.strip())
                tok = ""
            else:
                tok += ch
    if tok.strip():
        out.append(tok.strip())
    return [v for v in out if re.fullmatch(r"[A-Z]\w*", v)]


def fn_body(rs, name, after=None):
    """Body of `fn name` (first one at or after the text `after`); braces are counted."""
    start = rs.index(after) if after else 0
    m = re.compile(rf"\bfn\s+{name}\b[^{{]*\{{").search(rs, start)
    if not m:
        raise AssertionError(f"fn {name} not found")
    depth, i = 1, m.end()
    while depth:
        depth += {"{": 1, "}": -1}.get(rs[i], 0)
        i += 1
    return rs[m.end():i - 1]


def struct_fields(rs, name):
    m = re.search(rf"pub struct {name}\s*\{{(.*?)\n\}}", rs, flags=re.S)
    if not m:
        raise AssertionError(f"struct {name} not found")
    body = re.sub(r"//[^\n]*", "", m.group(1))
    return dict(re.findall(r"^\s*(?:pub\s+)?(\w+):\s*(.+?),?\s*$", body, flags=re.M))


def has_test(rs, name):
    """The Rust test `name` exists (behaviour is pinned there, not re-run here)."""
    return re.search(rf"\bfn\s+{name}\b", rs) is not None


def run_build():
    bash = find_bash()
    if bash is None:
        raise unittest.SkipTest("bash not found")
    return subprocess.run(
        [bash, str(BUILD_SCRIPT)],
        cwd=str(ROOT), capture_output=True, text=True, errors="replace", timeout=BUILD_TIMEOUT,
    )


# ---------------------------------------------------------------- content of the anchor
class TestTxKinds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)
        cls.sents = sentences(cls.tex)

    def test_sources_agree_on_three_kinds(self):
        code = enum_variants(code_only(src("tx.rs")), "Tx")
        self.assertEqual(set(code), TX_KINDS, f"tx.rs Tx variants {code}")
        spec_kinds = set(re.findall(r"`(\w+)\{", re.search(r"Tx kinds:([^\n]*)", spec_section(8)).group(1)))
        self.assertEqual(spec_kinds, TX_KINDS)
        self.assertIn("only RegisterTool, Revoke, AnchorAudit", adr(9))

    def test_text_names_exactly_the_three_kinds(self):
        named = set(re.findall(r"\\emph\{([A-Z][A-Za-z]+)\}", self.tex))
        self.assertEqual(named, TX_KINDS)
        camel = set(re.findall(r"\b(?:[A-Z][a-z]+){2,}\b", self.prose))
        extra = {c for c in camel - TX_KINDS if c not in {"Transparency"}}
        self.assertFalse(extra, f"CamelCase names that are not tx kinds: {extra}")
        self.assertRegex(self.prose, r"only three kinds of transaction")

    def test_each_kind_described(self):
        self.assertTrue(find_sentence(self.sents, r"^RegisterTool records a tool record"))
        self.assertTrue(find_sentence(self.sents, r"^Revoke removes trust from a subject"))
        self.assertTrue(find_sentence(self.sents, r"^AnchorAudit stores the Merkle root of a batch of audit entries"))

    def test_no_per_call_data_tokens_contracts(self):
        a = adr(9)
        for need in ("No per-call data", "no tokens", "no contracts"):
            self.assertIn(need, a)
        s = find_sentence(self.sents, r"per-call data", r"tokens", r"contracts")
        self.assertEqual(len(s), 1, "the 'no per-call data / no tokens / no contracts' statement is missing")
        self.assertRegex(s[0], r"\bno per-call data, no tokens and no (?:smart )?contracts\b")

    def test_hot_path_never_waits(self):
        self.assertIn("never waits for a block", adr(9))
        self.assertRegex(self.prose, r"never waits for a block")


# ---------------------------------------------------------------- chain
class TestChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)
        cls.sents = sentences(cls.tex)
        cls.chain = code_only(src("chain.rs"))
        cls.block = code_only(src("block.rs"))

    def test_n_equals_3f_plus_1(self):
        self.assertIn("N = 3f+1", spec_section(8))
        self.assertIn("N = 3f+1", adr(8))
        self.assertRegex(self.prose, r"N = 3f\+1 validators")

    def test_quorum_2f_plus_1_matches_code(self):
        # was: regex of the old one-line formula in Chain; now ValidatorSet::quorum, whitespace-tolerant
        self.assertIn("2f+1", adr(8))
        self.assertRegex(fn_body(self.chain, "quorum"), r"2\s*\*\s*\(.*?/\s*3\s*\)\s*\+\s*1")
        self.assertRegex(fn_body(self.chain, "is_final"), r"\bquorum\(\)")
        full = src("chain.rs")
        for t in ("quorum_is_2f_plus_1", "exactly_2f_vs_2f_plus_1_for_n10"):
            self.assertTrue(has_test(full, t), t)
        self.assertRegex(self.prose, r"final with 2f\+1 distinct valid votes")

    def test_only_known_formulas(self):
        # Boundary: no off-by-one quorum (2f, 3f, f) or other formula slipped in.
        forms = set(re.findall(r"\b\d*f\s*(?:[+-]\s*\d+)?", self.prose))
        forms = {f.replace(" ", "") for f in forms if re.search(r"\d", f)}
        self.assertTrue(forms <= {"3f+1", "2f+1", "f+1"}, forms)

    def test_genesis_rejects_bad_n_and_duplicate_keys(self):
        # was: regexes of the old Chain::new lines; now ValidatorSet::new, which Chain::new calls
        new = fn_body(self.chain, "new", after="impl ValidatorSet")
        self.assertRegex(new, r"is_multiple_of\(\s*3\s*\)|%\s*3")
        self.assertRegex(new, r"\bHashSet\b")
        self.assertIn("BadValidatorSet", new)
        self.assertRegex(fn_body(self.chain, "new", after="impl Chain"), r"ValidatorSet::new\(")
        self.assertTrue(has_test(src("chain.rs"), "validator_set_new_accepts_only_non_empty_3f_plus_1_distinct"))
        a = adr(22)
        self.assertIn("Genesis rejects N that is not 3f+1", a)
        self.assertIn("duplicate validator keys", a)
        self.assertRegex(self.prose, r"Genesis rejects any other N and any duplicate key")

    def test_quorum_intersection_claim(self):
        self.assertIn("share ≥ f+1 validators", adr(22))
        self.assertRegex(self.prose, r"two quorums of 2f\+1 validators share at least one honest validator")

    def test_proposer_round_robin(self):
        self.assertIn("validators[height mod N]", spec_section(8))
        self.assertRegex(self.prose, r"index height mod N")

    def test_header_fields_both_ways(self):
        spec = brace_fields(re.search(r"Header `(\{[^`]*\})`", spec_section(8)).group(1))
        self.assertEqual(spec, {"height", "prev", "ts", "proposer", "tx_root"})
        s = find_sentence(self.sents, r"header with the height")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?header with\s+", "", s[0]))
        table = [
            (r"\bheight\b", "height"),
            (r"previous hash", "prev"),
            (r"\btime\b", "ts"),
            (r"\bproposer\b", "proposer"),
            (r"Merkle root of its transactions", "tx_root"),
        ]
        got = []
        for it in items:
            hit = [f for p, f in table if re.search(p, it)]
            self.assertTrue(hit, f"header item {it!r} is not a spec header field")
            got.append(hit[0])
        self.assertEqual(set(got), spec)

    def test_honest_validator_rules(self):
        sec = spec_section(8)
        self.assertIn("signs at most one header per height", sec)
        self.assertIn("checks prev, tx_root and every tx signature", sec)
        self.assertRegex(self.prose, r"honest validator signs at most one header for each height")
        self.assertRegex(self.prose, r"checks the previous hash, the Merkle root and the signature of every transaction")

    def test_genesis_prev_is_hash_of_canonical_keys(self):
        gp = fn_body(self.chain, "genesis_prev")
        self.assertRegex(gp, r"\bcanon\(")
        self.assertRegex(gp, r"\bsha256\(")
        self.assertRegex(fn_body(self.chain, "tip_hash"), r"\bgenesis_prev\(\)")
        self.assertIn("hex(H(canon([hex pk in index order])))", spec_section(8))
        self.assertRegex(self.prose, r"hash of the canonical list of validator keys as its previous hash")

    def test_header_hash_is_tagged(self):
        self.assertRegex(fn_body(self.block, "hash", after="impl Header"), r"\bTAG_HEADER\b")
        core = (ROOT / "crates" / "tmcp-core" / "src" / "canon.rs").read_text(encoding="utf-8")
        self.assertRegex(core, r'TAG_HEADER:\s*&str\s*=\s*"tmcp1/header"')
        self.assertRegex(self.prose, r"header hash includes a type tag")

    def test_vote_is_typed_signature(self):
        # was: the string "tmcp1/vote" anywhere in block.rs (a doc comment passed); now the code uses TAG_VOTE
        self.assertRegex(fn_body(self.block, "vote_digest"), r"\bTAG_VOTE\b")
        self.assertRegex(self.prose, r"vote is a typed signature over the header")

    def test_safety_only_no_view_change(self):
        self.assertIn("Safety only; no view change", adr(8))
        self.assertRegex(self.prose, r"safety only and has no view change")
        self.assertRegex(self.prose, r"faulty proposer stalls its height")


# ---------------------------------------------------------------- light client
class TestLightClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)
        cls.sents = sentences(cls.tex)
        cls.tx = code_only(src("tx.rs"))
        cls.proof = code_only(src("proof.rs"))
        cls.errors = enum_variants(cls.proof, "LightError")

    def test_light_error_variants(self):
        # was: 7 variants; Rollback was added by the tool-rollback rule (spec 8)
        self.assertEqual(
            set(self.errors),
            {"StaleHeight", "NotFinal", "BadTx", "NotIncluded", "BadIndex", "Equivocation", "AnchorGap", "Rollback"},
        )

    def test_light_proof_fields(self):
        spec = brace_fields(re.search(r"Light proof `(\{[^`]*\})`", spec_section(8)).group(1))
        self.assertEqual(spec, {"header", "votes", "tx", "merkle_path"})
        s = find_sentence(self.sents, r"light proof holds")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?light proof holds\s+", "", s[0]))
        table = [(r"header", "header"), (r"votes", "votes"), (r"transaction", "tx"), (r"Merkle path", "merkle_path")]
        got = [next((f for p, f in table if re.search(p, it)), None) for it in items]
        self.assertNotIn(None, got, items)
        self.assertEqual(set(got), spec)

    def test_checked_against_genesis_set(self):
        self.assertIn("checked against the genesis validator set", spec_section(8))
        self.assertRegex(self.prose, r"checks the proof against the genesis validator set")
        self.assertIn("NotFinal", self.errors)
        self.assertIn("NotIncluded", self.errors)
        self.assertRegex(self.prose, r"checks the quorum and the path")

    def test_role_key_mapping_matches_code_and_adr(self):
        # Code: which KeyLookup map each Tx arm reads.
        verify = re.search(r"pub fn verify\(&self, keys: &KeyLookup\).*?\n    \}", self.tx, flags=re.S).group(0)
        code = {}
        for arm in re.split(r"\n\s*Tx::", verify)[1:]:
            kind = re.match(r"(\w+)", arm).group(1)
            m = re.search(r"keys\.(\w+)\.get", arm)
            self.assertIsNotNone(m, f"no key lookup for {kind}")
            code[kind] = m.group(1).rstrip("s")
        self.assertEqual(code, {"RegisterTool": "server", "Revoke": "issuer", "AnchorAudit": "logger"})
        a = adr(22)
        for kind, role in code.items():
            self.assertIn(f"{kind} → {role} keys", a)
        s = find_sentence(self.sents, r"role key")
        self.assertEqual(len(s), 1, s)
        text = dict((k, r) for r, k in re.findall(r"the (\w+) signs an? (\w+)", s[0]))
        self.assertEqual(text, code, f"text role mapping {text} != code {code}")

    def test_apply_targets(self):
        # was: regexes of the old match arms; pins now go through ToolHistory::admit
        ing = fn_body(self.proof, "ingest", after="impl LightClient")
        self.assertRegex(ing, r"Tx::Revoke\s*\{[^}]*\}\s*=>\s*trust_store\.revoke\(")
        self.assertRegex(ing, r"Tx::RegisterTool\(\w+\)\s*=>\s*match\s+self\.tools\.admit\(")
        self.assertRegex(ing, r"\btool_pins\(")
        self.assertRegex(self.prose, r"applies a Revoke to its trust store")
        self.assertRegex(self.prose, r"applies a RegisterTool to its tool pins")

    def test_late_revoke_applied_at_any_height(self):
        ing = fn_body(self.proof, "ingest", after="impl LightClient")
        self.assertRegex(ing, r"matches!\(\s*proof\.tx\s*,\s*Tx::Revoke\b")
        self.assertRegex(self.prose, r"applies a Revoke at any height, once the header is final, the block includes the transaction and the signature is valid")
        self.assertIn("Revoke: applied at any height once its header is final", spec_section(8))
        self.assertTrue(has_test(src("proof.rs"), "late_revoke_still_needs_finality_inclusion_and_signature"))

    def test_stale_register_and_anchor(self):
        ing = fn_body(self.proof, "ingest", after="impl LightClient")
        self.assertRegex(ing, r"height\s*<\s*self\.processed_height")
        self.assertRegex(self.prose, r"RegisterTool or AnchorAudit below the processed height is stale")

    def test_tool_rollback_refused(self):
        self.assertIn("Rollback", self.errors)
        admit = fn_body(self.proof, "admit", after="impl ToolHistory")
        self.assertRegex(admit, r"Admit::Rollback")
        self.assertRegex(admit, r"\bcontains\(")
        self.assertRegex(self.prose, r"refuses a tool definition that returns after the client replaced it")

    def test_no_prev_linkage_check_and_f_plus_1_bound(self):
        ing = fn_body(self.proof, "ingest", after="impl LightClient")
        self.assertNotRegex(ing, r"\.prev\b", "the light client must not read header.prev")
        self.assertRegex(self.prose, r"does not check the link between two headers")
        self.assertRegex(self.prose, r"needs at most f Byzantine validators")
        self.assertRegex(self.prose, r"With f\+1 Byzantine validators, two conflicting headers can both reach a quorum")
        self.assertRegex(self.prose, r"a test builds two conflicting final headers with f\+1 double signers")
        full = src("chain.rs")
        self.assertTrue(has_test(full, "f_plus_one_double_signers_can_finalise_two_headers"))
        self.assertTrue(has_test(full, "byzantine_safety_for_valid_3f_plus_1_sets"))

    def test_stale_height_described(self):
        self.assertIn("StaleHeight", self.errors)
        self.assertRegex(self.prose, r"apply it from that height")

    def test_equivocation_described_as_code(self):
        # was: regex of the old double_signers line; now the Evidence fields and the latch are parsed
        self.assertIn("Equivocation", self.errors)
        self.assertEqual(set(struct_fields(self.proof, "Evidence")), {"height", "first", "second", "double_signers"})
        ing = fn_body(self.proof, "ingest", after="impl LightClient")
        self.assertRegex(ing, r"self\.equivocation\s*=\s*Some\(")
        self.assertRegex(ing, r"if\s+let\s+Some\(\w+\)\s*=\s*&self\.equivocation")
        self.assertIn("Option<Box<Evidence>>", struct_fields(self.proof, "LightClient")["equivocation"])
        self.assertIn("keeps height → header hash", adr(24))
        self.assertRegex(self.prose, r"keeps the header hash of each height that it accepted")
        self.assertRegex(self.prose, r"second final header for the same height is an equivocation")
        self.assertRegex(self.prose, r"rejects it and names the validators that signed both headers")
        self.assertRegex(self.prose, r"evidence holds both headers and their valid votes, so a third party checks it with the genesis keys")
        self.assertRegex(self.prose, r"keeps the first evidence and returns it for every later proof")

    def test_contiguous_anchors(self):
        self.assertIn("AnchorGap", self.errors)
        # was: regex of the old `pl.checked_add(1)`; now check_anchor on the Anchor struct
        self.assertRegex(fn_body(self.proof, "check_anchor"), r"last_seq\s*\.checked_add\(\s*1\s*\)")
        self.assertEqual(set(struct_fields(self.proof, "Anchor")), {"first_seq", "last_seq", "root"})
        self.assertIn("first_seq = previous last_seq + 1", adr(24))
        self.assertRegex(self.prose, r"anchors of one audit log are contiguous")


# ---------------------------------------------------------------- translog
class TestTranslog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prose = prose(ledger_tex())
        cls.code = code_only(src("translog.rs"))

    def test_code_has_inclusion_and_no_gossip(self):
        # was also: no consistency function and "inclusion proofs only" in the code. Removed: the
        # baseline client now keeps a head and checks consistency (spec 8, ADR-040), so the text
        # no longer claims either; the spec-driven tests below check the new claims.
        fns = re.findall(r"pub fn (\w+)", self.code)
        self.assertIn("verify_inclusion", fns)
        self.assertIn("verify_sth", fns)
        for f in fns:
            self.assertNotRegex(f, r"gossip", f"translog.rs has {f}")

    def test_client_keeps_latest_head_per_spec(self):
        # was test_client_keeps_no_sth_state (old behaviour: older head accepted); the text and
        # spec 8 now describe the stateful client of ADR-040.
        sec8 = spec_section(8)
        self.assertIn("keeps `head: Option<Sth>`, the latest tree head it accepted", sec8)
        self.assertIn("verify_consistency(old, new)", sec8)
        self.assertIn("`Equivocation(Fork{first, second})`", sec8)
        self.assertIn("because a consistency proof is unsigned", sec8)
        self.assertIn("Two clients that never share a head are not protected", sec8)
        self.assertNotRegex(self.prose, r"keeps no tree head state|accepts an older tree head")
        self.assertRegex(self.prose, r"log client keeps the latest tree head that it accepted")

    def test_spec_and_adr_limits(self):
        # was: spec "no consistency proofs, no gossip" and ADR-010 text; removed with the claim
        self.assertIn("one operator", spec_section(8))
        self.assertIn("quorum-signed (k-of-n cosigned) log", adr(40))

    def test_text_limits(self):
        self.assertRegex(self.prose, r"RFC 6962")
        self.assertRegex(self.prose, r"One operator signs a tree head")
        self.assertRegex(self.prose, r"inclusion proofs against this head")
        self.assertRegex(self.prose, r"newer head needs an RFC 9162 consistency proof")
        self.assertRegex(self.prose, r"Two heads of the same size with different roots, both signed by the operator, are transferable evidence of a split view")
        self.assertRegex(self.prose, r"log client rejects a bad consistency proof without attribution, because the proof is unsigned")
        self.assertRegex(self.prose, r"baseline does not protect two isolated clients, which is the same limit as for the ledger client with f\+1 double signers")
        self.assertRegex(self.prose, r"Gossip[^.]*closes part of this gap")
        self.assertNotRegex(self.prose, r"no consistency proofs and no gossip|No client detects this split view")


class TestQuorumSignedFraming(unittest.TestCase):
    """R1-P3: the anchor is a quorum-signed log; split-view, role-key and absorbed value claims."""

    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)

    def test_title_and_framing(self):
        self.assertRegex(self.tex, r"\\section\{Quorum-Signed Ledger\}\s*\\label\{sec:ledger\}")
        self.assertRegex(self.prose, r"anchor is a quorum-signed log: a block is final when 2f\+1 of a fixed set of N = 3f\+1 validators cosign it")
        self.assertRegex(self.prose, r"quorum rule, 2f\+1 of N, comes from BFT consensus")
        self.assertNotRegex(self.prose, r"permissioned chain")

    def test_split_view_sentences_match_spec_l1_rows(self):
        sec9 = spec_section(9)
        self.assertRegex(sec9, r"\| L1 \| Split view \(\$\\le f\$ faulty\) \|")
        self.assertRegex(sec9, r"\| L1b \| Split view, f\+1 double signers \|")
        self.assertRegex(self.prose, r"For the ledger, with at most f faulty validators, quorum intersection prevents a split view")
        self.assertRegex(self.prose, r"With f\+1 or more double signers, a client that sees both headers detects the split and names the signers")

    def test_fixed_validator_set_and_single_issuer_limits(self):
        self.assertRegex(self.prose, r"design has no key rotation")
        self.assertRegex(self.prose, r"One issuer key alone signs a Revoke, with no threshold, so each issuer stays a single point of trust for revocation")
        self.assertIn("fixed at genesis", spec_section(8))
        verify = re.search(r"pub fn verify\(&self, keys: &KeyLookup\).*?\n    \}", code_only(src("tx.rs")), flags=re.S).group(0)
        self.assertEqual(len(re.findall(r"keys\.issuers\.get", verify)), 1)

    def test_no_single_validator_claim_and_proposer_delay(self):
        self.assertRegex(self.prose, r"no single validator can change a final record or make two conflicting headers final")
        self.assertRegex(self.prose, r"proposer can delay a transaction if the proposer omits the transaction from its block")
        self.assertRegex(self.prose, r"log client rejects a smaller head, and it rejects a split view at another size without evidence")
        self.assertRegex(self.prose, r"A client that receives both headers names the validators that sign two headers at one height")
        self.assertNotRegex(self.prose, r"hide or change a record")

    def test_absorbed_discussion_value_claims(self):
        self.assertRegex(self.prose, r"quorum-signed log helps when vendors do not trust one operator, because it is a neutral anchor")
        self.assertRegex(self.prose, r"adds no value on the hot path, because per-message checks use MACs and need no block")
        self.assertRegex(self.prose, r"a revocation takes effect only after the block is final")
        self.assertRegex(self.prose, r"A revocation does not end a live session, because the session ends at its expiry")
        self.assertIn("A revoke does not end a live session", spec_section(10))


# ---------------------------------------------------------------- no performance numbers
class TestNoPerformanceNumbers(unittest.TestCase):
    PERF = [
        r"\d[\d.,]*\s*(?:ms|µs|us|ns|s|sec|seconds?|minutes?)\b",
        r"\d[\d.,]*\s*(?:tx/s|TPS|tps|ops/s|req/s|blocks?/s)",
        r"\d[\d.,]*\s*(?:\\%|%|percent)",
        r"\d[\d.,]*\s*(?:×|\\times|x\b)",
        r"\d[\d.,]*\s*(?:KB|MB|GB|kB|bytes?)\b",
    ]

    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)

    def test_no_perf_units(self):
        for p in self.PERF:
            for t in (self.tex, self.prose):
                m = re.search(p, t)
                self.assertIsNone(m, f"performance-like number {m.group(0) if m else ''!r}")

    def test_only_formula_and_rfc_digits(self):
        t = re.sub(r"\b[23]?f\s*\+\s*1\b", " ", self.prose)
        t = re.sub(r"RFC\s*\d{4}", " ", t)
        digits = re.findall(r"\d+", t)
        self.assertFalse(digits, f"bare numbers belong in sec:eval: {digits}")

    def test_cost_claims_point_to_eval(self):
        self.assertRegex(self.prose, r"does not reduce latency or raise throughput")
        self.assertRegex(ledger_tex(), r"\\ref\{sec:eval\}")
        for word in (r"\bfaster\b", r"\bslower\b", r"\btimes (?:more|less|faster)\b", r"\boverhead of\b"):
            self.assertNotRegex(self.prose, word)


# ---------------------------------------------------------------- figure, labels, cites
class TestFigureAndRefs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.figs = re.findall(r"\\begin\{(figure\*?)\}(.*?)\\end\{\1\}", cls.tex, flags=re.S)
        cls.outside = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", " ", cls.tex, flags=re.S)

    def test_ledger_figure_dropped_for_the_page_budget(self):
        # was test_ledger_figure and test_exactly_one_float. R1-P9: Fig. 3 (figures/ledger.pdf) is
        # dropped to fit the 8-page body; its content is in the text, and the figure still showed
        # the stateless translog baseline that the text no longer describes.
        self.assertEqual(self.figs, [])
        self.assertNotIn("fig:ledger", self.tex)

    def test_keeps_section_label_once(self):
        self.assertEqual(self.tex.count("\\label{sec:ledger}"), 1)
        self.assertRegex(self.tex, r"\\section\{[^}]*\}\s*\\label\{sec:ledger\}")

    def test_every_ref_resolves_statically(self):
        labels = set()
        for p in SECTIONS_DIR.glob("*.tex"):
            labels |= set(re.findall(r"\\label\{([^}]*)\}", strip_comments(p.read_text(encoding="utf-8"))))
        for ref in re.findall(r"\\(?:auto|c|C|eq)?ref\{([^}]*)\}", self.tex):
            self.assertIn(ref, labels, f"\\ref{{{ref}}} has no \\label")

    def test_every_cite_is_in_bib(self):
        bib = (PAPER / "refs.bib").read_text(encoding="utf-8")
        keys = set(re.findall(r"@\w+\s*\{\s*([^,\s]+)\s*,", bib))
        cited = set()
        for grp in re.findall(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", self.tex):
            cited |= {k.strip() for k in grp.split(",") if k.strip()}
        self.assertTrue(cited, "no citation (RFC 6962 / CT expected)")
        self.assertFalse(cited - keys, f"unknown keys {cited - keys}")


class TestSte(unittest.TestCase):
    def test_ste_check_exits_zero(self):
        r = subprocess.run(
            [sys.executable, "-I", str(STE), str(LEDGER)], capture_output=True, text=True, errors="replace"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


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
        self.assertNotIn("Label(s) may have changed", log)

    def test_ledger_labels_in_aux(self):
        aux = BUILD_AUX.read_text(encoding="utf-8", errors="replace")
        for lab in ("sec:ledger", "sec:eval"):  # was also fig:ledger (dropped in R1-P9)
            self.assertIn(f"\\newlabel{{{lab}}}", aux)


class TestR1P3Review(unittest.TestCase):
    """R1-P3 review (diff + AC only): split-view scope, issuer trust, framing edges.
    Truth: spec 8/9 of r1-s1 (Two clients that never share a head are not protected, same
    as the ledger with f+1 double signers, L1b; Detect only for two heads of one size),
    KeyLookup in tx.rs, ADR-040."""

    @classmethod
    def setUpClass(cls):
        cls.tex = ledger_tex()
        cls.prose = prose(cls.tex)
        cls.sents = sentences(cls.tex)

    def subsection(self, title):
        m = re.search(r"\\subsection\{" + re.escape(title) + r"\}(.*?)(?=\\subsection\{|\Z)", self.tex, re.S)
        self.assertIsNotNone(m, f"no subsection {title}")
        return prose(m.group(1))

    def test_isolated_clients_limit_is_the_f_plus_one_case_of_the_ledger(self):
        # With at most f faulty validators two isolated ledger clients ARE protected (quorum
        # intersection), so "the same limit as for the ledger client" must name f+1 / L1b.
        s = find_sentence(self.sents, r"isolated clients")
        self.assertTrue(s, "the text states the isolated-client limit")
        for x in s:
            if re.search(r"ledger", x):
                self.assertRegex(x, r"f\+1|L1b", f"unscoped ledger comparison: {x}")

    def test_quorum_prevention_sentence_names_its_subject(self):
        # Inside the transparency-log subsection, "quorum intersection prevents a split view"
        # must say it is the ledger/anchor, not the log, that prevents it.
        sub = self.subsection("Transparency Log Baseline")
        for x in re.split(r"(?<=[.!?])\s+(?=[A-Z])", sub):
            if re.search(r"quorum intersection prevents", x):
                self.assertRegex(x, r"ledger|anchor|quorum-signed log", x)

    def test_no_single_issuer_key_claim(self):
        # KeyLookup.issuers is a map (federation: more than one issuer root, spec 3); one
        # issuer key alone suffices for a Revoke, but there is not a single issuer key.
        fields = struct_fields(code_only(src("tx.rs")), "KeyLookup")
        self.assertIn("HashMap", fields["issuers"])
        self.assertNotRegex(self.prose, r"[Tt]he single issuer key")

    def test_issuer_is_still_named_a_single_point_of_trust(self):
        self.assertRegex(self.prose, r"single point of trust for revocation")

    def test_view_at_another_size_gives_no_evidence(self):
        # spec 9 (r1-s1): a view at another size is rejected (BadConsistency or StaleHead)
        # without evidence; the text must not imply that every split yields evidence.
        sub = self.subsection("Transparency Log Baseline")
        self.assertRegex(sub, r"same size")
        self.assertRegex(sub, r"(older|smaller)[^.]*(head|size)[^.]*reject|reject[^.]*(older|smaller)")

    def test_consistency_sentence_cites_rfc9162(self):
        self.assertRegex(self.tex, r"consistency proof~?\\cite\{rfc9162\}")

    def test_stateless_baseline_phrases_absent(self):
        for stale in (r"keeps no tree head", r"accepts an older tree head", r"No client detects",
                      r"permissioned chain", r"inclusion proofs only", r"no consistency proofs"):
            with self.subTest(stale=stale):
                self.assertNotRegex(self.prose, stale)

    def test_f_bounds_both_sides(self):
        # boundary: at most f -> prevent; f+1 -> detect (never "at most f ... detect")
        self.assertRegex(self.prose, r"[Ww]ith at most f faulty validators, quorum intersection prevents")
        self.assertRegex(self.prose, r"[Ww]ith f\+1 or more double signers, a client that sees both headers detects")
        self.assertNotRegex(self.prose, r"at most f [^.]*detects")

    def test_no_key_rotation_matches_genesis_only_validators(self):
        self.assertIn("fixed at genesis", spec_section(8))
        self.assertNotRegex(self.prose, r"key rotation (is|are) supported|rotates? (the )?(validator )?keys")

    def test_sentence_split_helper_edges(self):
        self.assertEqual(sentences(""), [])
        self.assertEqual(find_sentence([], r"x"), [])


if __name__ == "__main__":
    unittest.main()
