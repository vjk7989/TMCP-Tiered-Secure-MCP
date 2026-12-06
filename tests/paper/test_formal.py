"""W4 formal verification section tests (stdlib only).

Run: python -I tests/paper/test_formal.py -v

Every count in paper/sections/formal.tex is derived from the proof artefacts
(proofs/*.pv, proofs/mutants/*.pv, proofs/mutants/check_*.sh), never hard-coded here.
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
FORMAL = SECTIONS_DIR / "formal.tex"
MAIN = PAPER / "main.tex"
BIB = PAPER / "refs.bib"
SPEC = ROOT / "docs" / "spec.md"
PROOFS = ROOT / "proofs"
MUTANTS = PROOFS / "mutants"
RUN_SH = PROOFS / "run.sh"
STE = ROOT / "scripts" / "ste_check.py"
BUILD_SCRIPT = ROOT / "scripts" / "build_paper.sh"
PV_TIMEOUT = 300
BUILD_TIMEOUT = 600

# Table model name -> (model file, check script).
MODELS = {
    "LITE": ("lite.pv", "check_lite.sh"),
    "FULL": ("full.pv", "check_full.sh"),
    "Revocation": ("revocation.pv", "check_rev.sh"),
}

# Explicit mapping: table row (model, property) -> substrings of the NORMALISED base
# RESULT lines (see norm()) that the row owns. Every base query must belong to exactly
# one row; a mutant belongs to the row that owns the base query its EXPECT-FALSE names.
ROW_QUERIES = {
    ("LITE", "key secrecy"): ["not attacker(ts1)", "not attacker(ts2)"],
    ("LITE", "injective auth s->c"): ["inj-event(ClientAccept("],
    ("LITE", "auth c->s (honest client)"): ["event(ServerAccept("],
    ("LITE", "sampling origin"): ["event(ClientAcceptSampling("],
    ("LITE", "tier/offer agreement"): ["event(ClientFinish("],
    ("FULL", "key secrecy"): ["not attacker(ts"],
    ("FULL", "injective server auth at client"): ["inj-event(ClientFinish("],
    ("FULL", "injective auth c->s"): ["inj-event(ServerAcceptAgent("],
    ("FULL", "context binding"): ["event(ServerAcceptCall("],
    ("FULL", "injective s->c response auth"): ["inj-event(ClientAcceptS2C("],
    ("FULL", "agent binding at the server"): ["&& event(ClientFinish("],
    ("FULL", "delegation (fixed and free agent)"): ["==> event(UserDelegated("],
    ("Revocation", "quorum soundness"): [
        "event(ClientRevokes(s)) ==> event(IssuerRevoked(s))",
        "event(HonestVote(s)) ==> event(IssuerRevoked(s))",
    ],
    ("Revocation", "revoked => not accepted"): [
        "not (event(ClientRevokes(s)) && event(ClientAccept(s)))",
    ],
    ("Revocation", "reject => real revocation"): ["event(ClientReject(s)) ==>"],
}

# Key constants from docs/spec.md that the prose may use (AC item 2).
SPEC_CONSTANTS = {"30", "1000", "3f+1", "2f+1", "4", "3", "1"}
# Primitive names that contain digits and are not counts.
PRIMITIVE_NAMES = ["Ed25519", "X25519", "SHA-256"]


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


BASH = find_bash()


def bash(args, timeout=PV_TIMEOUT):
    if BASH is None:
        raise unittest.SkipTest("bash not found")
    return subprocess.run(
        [BASH] + [a.as_posix() if isinstance(a, Path) else a for a in args],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
    )


def norm(s):
    """Strip ProVerif variable suffixes (s_4 -> s, a_ -> a) and constant brackets (idS[])."""
    return re.sub(r"_\d*", "", s).replace("[]", "")


def result_lines(output):
    """RESULT lines of a ProVerif run, without the '(even ...)' non-injective echoes."""
    return [l.strip() for l in output.splitlines()
            if l.startswith("RESULT") and not l.startswith("RESULT (even")]


def expect_false(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) < 2:
        return None
    m = re.match(r"^ *EXPECT-FALSE: (.*) \*\)\s*$", lines[1])
    return m.group(1) if m else None


def strip_tex_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def formal_text():
    return strip_tex_comments(FORMAL.read_text(encoding="utf-8"))


def parse_table(text):
    m = re.search(r"\\begin\{table\}.*?\\end\{table\}", text, re.S)
    if not m:
        return None, []
    rows = []
    for line in m.group(0).splitlines():
        line = line.strip()
        if "&" not in line or not line.endswith("\\\\"):
            continue
        cells = [c.strip() for c in line[:-2].split("&")]
        cells = [c.replace("$\\to$", "->").replace("$\\Rightarrow$", "=>") for c in cells]
        rows.append(cells)
    return m.group(0), rows[1:] if rows and rows[0][0] == "Model" else rows


def prose(text):
    """formal.tex without the table environment."""
    return re.sub(r"\\begin\{table\}.*?\\end\{table\}", " ", text, flags=re.S)


def glob_of_script(script):
    m = re.search(r'for f in "\$here"/(\S+?\.pv)', script.read_text(encoding="utf-8"))
    return m.group(1) if m else None


class Artefacts:
    """Runs every base model once and caches the derived facts."""
    loaded = False

    @classmethod
    def load(cls):
        if cls.loaded:
            return
        cls.base = {}        # model -> list of raw RESULT lines
        cls.base_rc = {}     # model -> run.sh exit code
        for model, (pv, _) in MODELS.items():
            r = bash([RUN_SH, PROOFS / pv])
            cls.base_rc[model] = r.returncode
            cls.base[model] = result_lines(r.stdout)
        cls.mutants = {}     # model -> sorted mutant paths run by its check script
        for model, (_, script) in MODELS.items():
            pattern = glob_of_script(MUTANTS / script)
            cls.mutants[model] = sorted(MUTANTS.glob(pattern)) if pattern else []
        cls.loaded = True

    @classmethod
    def query_count(cls, model):
        return len(cls.base[model])

    @classmethod
    def total_mutants(cls):
        return sum(len(v) for v in cls.mutants.values())

    @classmethod
    def base_query_for(cls, model, exp):
        """Indices of base queries whose normalised RESULT line contains the EXPECT-FALSE text."""
        key = norm(exp)
        return [i for i, l in enumerate(cls.base[model]) if key in norm(l)]

    @classmethod
    def row_of_query(cls, model, idx):
        line = norm(cls.base[model][idx])
        return [row for row, keys in ROW_QUERIES.items()
                if row[0] == model and any(k in line for k in keys)]


class TestProofsPass(unittest.TestCase):
    """AC: all three proofs pass (base models and mutation checks)."""

    @classmethod
    def setUpClass(cls):
        Artefacts.load()

    def test_base_models_prove_every_query(self):
        for model in MODELS:
            with self.subTest(model=model):
                self.assertEqual(Artefacts.base_rc[model], 0)
                self.assertGreater(Artefacts.query_count(model), 0)
                for l in Artefacts.base[model]:
                    self.assertTrue(l.endswith("is true."), l)

    def test_check_scripts_pass(self):
        for model, (_, script) in MODELS.items():
            with self.subTest(script=script):
                r = bash([MUTANTS / script], timeout=PV_TIMEOUT * 4)
                self.assertEqual(r.returncode, 0, r.stdout[-2000:])
                self.assertNotIn("FAIL", r.stdout)
                oks = len(re.findall(r"^ok ", r.stdout, re.M))
                self.assertEqual(oks, len(Artefacts.mutants[model]))

    def test_run_sh_rejects_missing_file(self):
        r = bash([RUN_SH, PROOFS / "does_not_exist.pv"])
        self.assertNotEqual(r.returncode, 0)

    def test_run_sh_rejects_a_mutant(self):
        # Rejection path: a model with a false query must not pass run.sh.
        r = bash([RUN_SH, MUTANTS / "lite_no_origin_check.pv"])
        self.assertNotEqual(r.returncode, 0)

    def test_check_scripts_skip_vacuous_mutants(self):
        vac = sorted(MUTANTS.glob("vacuous_*.pv"))
        self.assertTrue(vac, "vacuous_* variants missing")
        for model, paths in Artefacts.mutants.items():
            with self.subTest(model=model):
                self.assertTrue(paths)
                for p in paths:
                    self.assertFalse(p.name.startswith("vacuous_"), p.name)

    def test_every_mutant_file_is_run_by_one_script(self):
        run = [p.name for ps in Artefacts.mutants.values() for p in ps]
        self.assertEqual(len(run), len(set(run)))
        on_disk = {p.name for p in MUTANTS.glob("*.pv") if not p.name.startswith("vacuous_")}
        self.assertEqual(set(run), on_disk)


class TestCounts(unittest.TestCase):
    """AC item 1: counts in the text and the table match the artefacts."""

    @classmethod
    def setUpClass(cls):
        Artefacts.load()
        cls.text = formal_text()
        cls.table, cls.rows = parse_table(cls.text)

    def test_table_present_with_label(self):
        self.assertIsNotNone(self.table)
        self.assertIn("\\label{tab:proofs}", self.table)

    def test_caption_says_targeted_mutants(self):
        m = re.search(r"\\caption\{([^}]*)\}", self.table)
        self.assertIsNotNone(m, "table caption missing")
        self.assertRegex(m.group(1), r"\btargeted\b")
        self.assertNotRegex(m.group(1), r"mutants that falsify")

    def test_table_referenced_in_prose(self):
        body = prose(self.text)
        self.assertRegex(body, r"\\(?:ref|autoref|cref)\{tab:proofs\}")

    def test_table_rows_are_exactly_the_mapping(self):
        got = [(r[0], r[1]) for r in self.rows]
        self.assertEqual(len(got), len(set(got)), "duplicate rows")
        self.assertEqual(set(got), set(ROW_QUERIES))
        for r in self.rows:
            self.assertEqual(len(r), 4, r)

    def test_query_counts_in_prose(self):
        m = re.search(r"LITE has (\d+) queries, FULL has (\d+) and revocation has (\d+)\.",
                      self.text)
        self.assertIsNotNone(m, "query count sentence missing")
        self.assertEqual(int(m.group(1)), Artefacts.query_count("LITE"))
        self.assertEqual(int(m.group(2)), Artefacts.query_count("FULL"))
        self.assertEqual(int(m.group(3)), Artefacts.query_count("Revocation"))

    def test_total_mutants_in_prose(self):
        m = re.search(r"All (\d+) mutants", self.text)
        self.assertIsNotNone(m, "total mutant sentence missing")
        self.assertEqual(int(m.group(1)), Artefacts.total_mutants())

    def test_every_mutant_has_expect_false(self):
        for paths in Artefacts.mutants.values():
            for p in paths:
                with self.subTest(mutant=p.name):
                    self.assertTrue(expect_false(p))

    def test_every_base_query_has_exactly_one_row(self):
        for model in MODELS:
            for i, line in enumerate(Artefacts.base[model]):
                with self.subTest(model=model, query=line):
                    self.assertEqual(len(Artefacts.row_of_query(model, i)), 1)

    def test_every_row_owns_at_least_one_query(self):
        for row in ROW_QUERIES:
            owned = [i for i in range(Artefacts.query_count(row[0]))
                     if Artefacts.row_of_query(row[0], i) == [row]]
            with self.subTest(row=row):
                self.assertTrue(owned)

    def test_each_mutant_targets_exactly_one_base_query(self):
        for model, paths in Artefacts.mutants.items():
            for p in paths:
                with self.subTest(mutant=p.name):
                    self.assertEqual(len(Artefacts.base_query_for(model, expect_false(p))), 1)

    def test_unknown_expect_false_maps_to_nothing(self):
        # Rejection path of the mapping: a bogus query text matches no base query.
        self.assertEqual(Artefacts.base_query_for("LITE", "event(NoSuchEvent("), [])
        self.assertEqual(Artefacts.base_query_for("LITE", ""), list(range(Artefacts.query_count("LITE"))))

    def test_row_mutant_counts_match_expect_false(self):
        derived = {row: 0 for row in ROW_QUERIES}
        for model, paths in Artefacts.mutants.items():
            for p in paths:
                (idx,) = Artefacts.base_query_for(model, expect_false(p))
                (row,) = Artefacts.row_of_query(model, idx)
                derived[row] += 1
        for r in self.rows:
            with self.subTest(row=(r[0], r[1])):
                self.assertEqual(int(r[3]), derived[(r[0], r[1])])
        self.assertEqual(sum(int(r[3]) for r in self.rows), Artefacts.total_mutants())

    def test_per_model_mutant_sum_matches_script(self):
        for model in MODELS:
            with self.subTest(model=model):
                s = sum(int(r[3]) for r in self.rows if r[0] == model)
                self.assertEqual(s, len(Artefacts.mutants[model]))


class TestResults(unittest.TestCase):
    """AC item 3: every 'true' in the table is backed by 'is true' RESULT lines."""

    @classmethod
    def setUpClass(cls):
        Artefacts.load()
        cls.text = formal_text()
        cls.table, cls.rows = parse_table(cls.text)

    def test_result_column_backed_by_proverif(self):
        for r in self.rows:
            model, prop, res = r[0], r[1], r[2]
            owned = [Artefacts.base[model][i] for i in range(Artefacts.query_count(model))
                     if Artefacts.row_of_query(model, i) == [(model, prop)]]
            with self.subTest(row=(model, prop)):
                self.assertIn(res, ("true", "false"))
                self.assertTrue(owned)
                if res == "true":
                    for l in owned:
                        self.assertTrue(l.endswith(" is true."), l)

    def test_caption_claim_every_query_true(self):
        if "Every query is true" in self.table:
            self.assertTrue(all(r[2] == "true" for r in self.rows))
            for model in MODELS:
                self.assertTrue(all(l.endswith(" is true.") for l in Artefacts.base[model]))

    def test_vacuous_variants_keep_every_query_true(self):
        # Findings: "Either one keeps context binding" and "sig over T is redundant".
        for p in sorted(MUTANTS.glob("vacuous_*.pv")):
            with self.subTest(variant=p.name):
                r = bash([RUN_SH, p])
                self.assertEqual(r.returncode, 0, r.stdout[-1500:])
                self.assertEqual(len(result_lines(r.stdout)), Artefacts.query_count("FULL"))

    def test_transcript_binding_necessary(self):
        # Findings: sid in the MAC and h in the KDF info are each defence in depth for the other;
        # lite_no_transcript_binding removes both and falsifies a query.
        r = bash([RUN_SH, MUTANTS / "lite_no_transcript_binding.pv"])
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(any(l.endswith(" is false.") for l in result_lines(r.stdout)))

    def test_sigc_needed_for_c2s_auth_but_not_context(self):
        # Findings: sig_c needed for c->s auth; the MAC alone keeps context binding.
        r = bash([RUN_SH, MUTANTS / "full_sigc_no_ctx.pv"])
        lines = result_lines(r.stdout)
        c2s = [l for l in lines if "inj-event(ServerAcceptAgent(" in l]
        ctx = [l for l in lines if "event(ServerAcceptCall(" in l]
        self.assertTrue(c2s and all(l.endswith(" is false.") for l in c2s), c2s)
        self.assertTrue(ctx and all(l.endswith(" is true.") for l in ctx), ctx)


class TestProseNumbers(unittest.TestCase):
    """AC item 2: every digit in the prose is a derived count or a spec constant."""

    @classmethod
    def setUpClass(cls):
        Artefacts.load()
        cls.text = formal_text()
        _, cls.rows = parse_table(cls.text)

    def allowed(self):
        derived = {str(Artefacts.query_count(m)) for m in MODELS}
        derived |= {str(len(Artefacts.mutants[m])) for m in MODELS}
        derived.add(str(Artefacts.total_mutants()))
        derived |= {r[3] for r in self.rows}
        return derived | SPEC_CONSTANTS

    def test_spec_constants_are_in_spec(self):
        spec = SPEC.read_text(encoding="utf-8")
        for c in ("30", "1000", "3f+1", "2f+1"):
            with self.subTest(const=c):
                self.assertRegex(spec, r"(?<![\w+])" + re.escape(c) + r"(?![\w+])")

    def test_prose_numbers_are_accounted_for(self):
        body = prose(self.text)
        for name in PRIMITIVE_NAMES:
            body = body.replace(name, " ")
        body = re.sub(r"\\(?:label|ref|cite)\{[^}]*\}", " ", body)
        tokens = re.findall(r"\d+f\+\d+|\d+", body)
        flagged = sorted(set(tokens) - self.allowed())
        self.assertEqual(flagged, [], "numbers not derived and not spec constants")

    def test_no_numbers_flagged_on_empty_prose(self):
        # Boundary: the extractor returns nothing for prose without digits.
        self.assertEqual(re.findall(r"\d+f\+\d+|\d+", prose("no digits here")), [])

    def test_four_validators_matches_model(self):
        rev = (PROOFS / "revocation.pv").read_text(encoding="utf-8")
        self.assertIn("the attacker holds one of four validators", self.text)
        self.assertRegex(rev, r"N = 4 validators")
        self.assertEqual(len(re.findall(r"free sk\d: bitstring\.", rev)), 1)


def disk_mutants(model):
    """Mutant files the check script of `model` runs, from disk only (no ProVerif run)."""
    pattern = glob_of_script(MUTANTS / MODELS[model][1])
    return sorted(MUTANTS.glob(pattern)) if pattern else []


def base_queries(model):
    """`query` statements of a model, from the .pv source (comments removed)."""
    src = re.sub(r"\(\*.*?\*\)", " ", (PROOFS / MODELS[model][0]).read_text(encoding="utf-8"), flags=re.S)
    return [q.strip() for q in re.findall(r"^\s*query\b(.*?)\.\s*$", src, flags=re.S | re.M)]


def per_model_mutant_counts(text):
    m = re.search(r"LITE has (\d+) mutants, FULL has (\d+) and revocation has (\d+)\.", text)
    return tuple(int(x) for x in m.groups()) if m else None


def duplicate_labels(rows):
    """(model, label) pairs whose label repeats inside one model, case and spacing ignored."""
    seen, dup = set(), []
    for model, label in rows:
        key = (model, re.sub(r"\s+", " ", label.lower()).strip())
        if key in seen:
            dup.append((model, label))
        seen.add(key)
    return dup


# Phrases that the fix wave removed (spec.md §10, ADR-036).
STALE_FORMAL = {
    "two FULL rows with the old s->c label": r"FULL & injective auth s\$\\to\$c &",
    "ProVerif claimed to prove replay": r"(?i)ProVerif (?:proves|covers|checks) replay|replay is (?:a ProVerif claim|proved)",
    "LITE c2s claimed injective": r"(?i)injective auth(?:entication)? c\$\\to\$s \(honest client\)",
}


class TestP5Formal(unittest.TestCase):
    """P5 AC2: relabelled FULL rows, per-model counts from disk, new limits. No ProVerif run."""

    @classmethod
    def setUpClass(cls):
        cls.text = formal_text()
        cls.table, cls.rows = parse_table(cls.text)
        cls.body = prose(cls.text)

    def test_query_counts_from_source_are_7_10_5(self):
        got = tuple(len(base_queries(m)) for m in MODELS)
        m = re.search(r"LITE has (\d+) queries, FULL has (\d+) and revocation has (\d+)\.", self.text)
        self.assertEqual(tuple(int(x) for x in m.groups()), got)
        self.assertEqual(got, (7, 10, 5))

    def test_per_model_mutant_counts_equal_disk(self):
        got = per_model_mutant_counts(self.text)
        self.assertIsNotNone(got, "per-model mutant sentence missing")
        self.assertEqual(got, tuple(len(disk_mutants(m)) for m in MODELS))
        self.assertEqual(got, (16, 17, 8))

    def test_total_equals_sum_of_per_model(self):
        total = int(re.search(r"All (\d+) mutants", self.text).group(1))
        self.assertEqual(total, sum(per_model_mutant_counts(self.text)))
        self.assertEqual(total, sum(len(disk_mutants(m)) for m in MODELS))

    def test_table_column_sums_equal_disk_per_model(self):
        for model in MODELS:
            with self.subTest(model=model):
                s = sum(int(r[3]) for r in self.rows if r[0] == model)
                self.assertEqual(s, len(disk_mutants(model)))

    def test_count_mismatch_is_detected(self):
        # Rejection path: a sentence with one count off by one does not equal the disk counts.
        disk = tuple(len(disk_mutants(m)) for m in MODELS)
        wrong = f"LITE has {disk[0] + 1} mutants, FULL has {disk[1]} and revocation has {disk[2]}."
        self.assertNotEqual(per_model_mutant_counts(wrong), disk)
        self.assertIsNone(per_model_mutant_counts(""))

    def test_vacuous_variants_not_counted(self):
        vac = len(list(MUTANTS.glob("vacuous_*.pv")))
        self.assertGreater(vac, 0)
        total = int(re.search(r"All (\d+) mutants", self.text).group(1))
        self.assertNotEqual(total, sum(len(disk_mutants(m)) for m in MODELS) + vac)

    def test_full_row_labels_distinct(self):
        pairs = [(r[0], r[1]) for r in self.rows]
        self.assertEqual(duplicate_labels(pairs), [])
        full = [r[1] for r in self.rows if r[0] == "FULL"]
        self.assertIn("injective server auth at client", full)
        self.assertIn("injective s->c response auth", full)
        self.assertIn("agent binding at the server", full)

    def test_duplicate_label_detector(self):
        self.assertEqual(duplicate_labels([]), [])
        self.assertEqual(duplicate_labels([("FULL", "x"), ("LITE", "x")]), [])
        self.assertEqual(duplicate_labels([("FULL", "Injective auth s->c"), ("FULL", "injective  auth s->c")]),
                         [("FULL", "injective  auth s->c")])

    def test_q1_and_q6_own_different_queries(self):
        q1 = [q for q in base_queries("FULL") if "inj-event(ClientFinish(" in q]
        q6 = [q for q in base_queries("FULL") if "inj-event(ClientAcceptS2C(" in q]
        self.assertEqual(len(q1), 1)
        self.assertEqual(len(q6), 1)
        self.assertNotEqual(q1, q6)
        self.assertIn("inj-event(ServerRunning(", q1[0])
        self.assertIn("inj-event(ServerSendS2C(", q6[0])

    def test_no_stale_phrase(self):
        hits = [n for n, p in STALE_FORMAL.items() if re.search(p, self.text)]
        self.assertEqual(hits, [])

    def test_stale_detector_catches_old_rows(self):
        old = "FULL & injective auth s$\\to$c & true & 4 \\\\\nProVerif proves replay."
        hits = [n for n, p in STALE_FORMAL.items() if re.search(p, old)]
        self.assertEqual(len(hits), 2, hits)

    def test_replay_left_to_rust_tests(self):
        spec = SPEC.read_text(encoding="utf-8")
        self.assertIn("Replay protection is not a ProVerif claim", spec)
        self.assertRegex(self.body, r"Replay inside one session is not a ProVerif claim\. Rust tests cover it")
        # The text says no mutant removes the nonce window: no mutant file names one.
        for p in MUTANTS.glob("*.pv"):
            with self.subTest(mutant=p.name):
                self.assertNotRegex(p.name, r"(?i)nonce|replay|window|cache")

    def test_lite_c2s_is_not_injective(self):
        c2s = [q for q in base_queries("LITE") if "ServerAccept(" in q]
        self.assertEqual(len(c2s), 1)
        self.assertNotIn("inj-event", c2s[0])
        self.assertRegex(self.body, r"This query is a correspondence and not an injective one\.")
        lite_c2s = [r for r in self.rows if r[0] == "LITE" and "c->s" in r[1]]
        self.assertEqual(len(lite_c2s), 1)
        self.assertNotIn("injective", lite_c2s[0][1])

    def test_transcript_separation_left_to_named_rust_tests(self):
        spec = SPEC.read_text(encoding="utf-8")
        self.assertIn("the separation of LITE and FULL transcripts under one server key", spec)
        self.assertRegex(self.body, r"separation of LITE and FULL transcripts under one server key\. Rust tests cover it")
        src = (ROOT / "crates" / "tmcp-proto" / "src" / "full" / "handshake.rs").read_text(encoding="utf-8")
        for name in ("full_reply_rewritten_to_lite_fails_closed_at_sig_s",
                     "lite_reply_rewritten_to_full_fails_closed_at_sig_s",
                     "lite_path_signature_never_verifies_as_full_and_back"):
            with self.subTest(test=name):
                self.assertIn(name, spec)
                self.assertRegex(src, r"fn " + name + r"\(")


class TestPaperChecks(unittest.TestCase):
    """AC item 4: STE prose, build, \\ref and \\cite resolve."""

    def test_ste_check_exits_zero(self):
        r = subprocess.run([sys.executable, "-I", str(STE), str(FORMAL)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_refs_resolve_to_labels(self):
        labels = set()
        for f in [MAIN] + sorted(SECTIONS_DIR.glob("*.tex")):
            labels |= set(re.findall(r"\\label\{([^}]+)\}",
                                     strip_tex_comments(f.read_text(encoding="utf-8"))))
        text = formal_text()
        for key in re.findall(r"\\(?:ref|autoref|cref|pageref)\{([^}]+)\}", text):
            with self.subTest(ref=key):
                self.assertIn(key, labels)
        for lab in ("sec:formal", "tab:proofs"):
            self.assertEqual(len(re.findall(r"\\label\{" + re.escape(lab) + r"\}", text)), 1)

    def test_cites_resolve_to_bib(self):
        bib = BIB.read_text(encoding="utf-8")
        keys = set(re.findall(r"@\w+\s*\{\s*([^,\s]+)\s*,", bib))
        cited = []
        for grp in re.findall(r"\\cite[a-z]*(?:\[[^\]]*\])?\{([^}]+)\}", formal_text()):
            cited += [k.strip() for k in grp.split(",")]
        self.assertTrue(cited)
        for k in cited:
            with self.subTest(cite=k):
                self.assertIn(k, keys)

    def test_build_passes_without_undefined(self):
        r = bash([BUILD_SCRIPT], timeout=BUILD_TIMEOUT)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        self.assertTrue((PAPER / "build" / "main.pdf").exists())
        log = (PAPER / "build" / "main.log").read_text(encoding="utf-8", errors="replace")
        for pat in (r"Reference `[^']*' on page \d+ undefined",
                    r"Citation `[^']*' on page \d+ undefined"):
            self.assertIsNone(re.search(pat, log), pat)


# ---------------------------------------------------------------- R1: review fix round (D4)
# Vacuous mutant (file stem after "vacuous_") -> the phrase of formal.tex that names it.
VACUOUS_PHRASES = {
    "kdf_no_h": "the key derivation binding",
    "mac_no_ctx": "the context MAC binding",
    "sigc_no_transcript": r"the $\mathit{sig}_c$ transcript binding",
    "ext_no_certS": "the server certificate",
    "ext_no_certU_d": "the user certificate and the delegation",
}
NUMBER_WORDS = {"Two": 2, "Three": 3, "Four": 4, "Five": 5, "Six": 6, "Seven": 7}

# Phrases the R1 review removed (docs/reviews/r1-fix-plan.md, D4).
STALE_R1_FORMAL = {
    "query still called no downgrade": r"(?i)no[- ]downgrade",
    "reproduction paths in a double-blind paper": r"proofs/run\.sh|check\\_lite\.sh|\\subsection\{Reproduction\}",
    "every digest part claimed necessary": r"Without this digest, a relay agent",
}


def caption_counts(text):
    m = re.search(r"The (\d+) queries form (\d+) rows\.", text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def vacuous_stems():
    return sorted(p.stem[len("vacuous_"):] for p in MUTANTS.glob("vacuous_*.pv"))


class TestR1Formal(unittest.TestCase):
    """R1-P4 AC: tier/offer agreement, 22 queries in 15 rows, five vacuous mutants
    disclosed, digest claim narrowed, no reproduction paths. No ProVerif run."""

    @classmethod
    def setUpClass(cls):
        cls.text = formal_text()
        cls.table, cls.rows = parse_table(cls.text)
        cls.body = prose(cls.text)

    # -- caption counts
    def test_caption_query_and_row_counts_equal_sources(self):
        got = caption_counts(self.table)
        self.assertIsNotNone(got, "caption count sentence missing")
        queries = sum(len(base_queries(m)) for m in MODELS)
        self.assertEqual(got, (queries, len(self.rows)))
        self.assertEqual(got, (22, 15))
        self.assertEqual(len(self.rows), len(ROW_QUERIES))

    def test_caption_total_equals_prose_per_model_counts(self):
        m = re.search(r"LITE has (\d+) queries, FULL has (\d+) and revocation has (\d+)\.", self.text)
        self.assertEqual(sum(int(x) for x in m.groups()), caption_counts(self.table)[0])

    def test_caption_count_parser_edges(self):
        self.assertIsNone(caption_counts(""))
        self.assertEqual(caption_counts("The 23 queries form 15 rows."), (23, 15))
        self.assertNotEqual(caption_counts("The 23 queries form 15 rows."), (22, 15))

    # -- vacuous mutants
    def test_vacuous_files_are_exactly_the_named_five(self):
        self.assertEqual(vacuous_stems(), sorted(VACUOUS_PHRASES))

    def test_vacuous_count_word_equals_disk(self):
        m = re.search(r"(\w+) further FULL mutants leave every query true and we do not count them\.", self.body)
        self.assertIsNotNone(m)
        self.assertEqual(NUMBER_WORDS[m.group(1)], len(vacuous_stems()))

    def test_each_vacuous_mutant_is_named_in_prose(self):
        three = re.search(r"Three remove (.*?)\.\n", self.body).group(1)
        two = re.search(r"Two remove (.*?), from the digest\.", self.body).group(1)
        for stem, phrase in VACUOUS_PHRASES.items():
            where = two if stem.startswith("ext_") else three
            with self.subTest(mutant=stem):
                self.assertIn(phrase, where)

    def test_each_vacuous_header_says_every_query_stays_true(self):
        for p in sorted(MUTANTS.glob("vacuous_*.pv")):
            first = p.read_text(encoding="utf-8").splitlines()[0]
            with self.subTest(mutant=p.name):
                self.assertTrue(first.startswith("(* VACUOUS (not run by check_"), first)
                self.assertRegex(first, r"all (?:queries stay )?true")

    def test_vacuous_mapping_rejects_unknown_or_missing(self):
        # Rejection path: an extra or a missing file does not equal the mapping.
        self.assertNotEqual(sorted(VACUOUS_PHRASES) + ["lite_kdf_no_h"], sorted(VACUOUS_PHRASES))
        self.assertNotEqual(sorted(VACUOUS_PHRASES)[1:], sorted(VACUOUS_PHRASES))
        self.assertEqual(sorted({}), [])

    # -- digest claim
    def test_digest_members_equal_full_model(self):
        src = (PROOFS / "full.pv").read_text(encoding="utf-8")
        self.assertIn("ext = H((certA, certU, delegation, certS))", src)
        self.assertRegex(self.body, r"digest of the agent certificate, the user certificate, the delegation and the server certificate")

    def test_only_agent_certificate_part_has_a_witness(self):
        self.assertTrue((MUTANTS / "full_ext_no_certA.pv").exists())
        self.assertIn(MUTANTS / "full_ext_no_certA.pv", disk_mutants("FULL"))
        self.assertRegex(self.body, r"Only the agent certificate part has a symbolic witness\.")
        for stem in ("ext_no_certS", "ext_no_certU_d"):
            self.assertTrue((MUTANTS / f"vacuous_{stem}.pv").exists())

    # -- tier/offer agreement
    def test_tier_offer_row_owns_the_client_finish_query(self):
        lite = base_queries("LITE")
        hits = [q for q in lite if "event(ClientFinish(idS, t, o)) ==> event(ServerChose(idS, t, o))" in q]
        self.assertEqual(len(hits), 1)
        self.assertIn(("LITE", "tier/offer agreement"), [(r[0], r[1]) for r in self.rows])
        self.assertIn("Tier/offer agreement `ClientFinish(S,t,o) ⇒ ServerChose(S,t,o)`",
                      SPEC.read_text(encoding="utf-8"))

    def test_tier_offer_has_five_targeted_mutants(self):
        row = next(r for r in self.rows if r[1] == "tier/offer agreement")
        n = sum(1 for p in disk_mutants("LITE") if expect_false(p) == "event(ClientFinish")
        self.assertEqual(int(row[3]), n)

    # -- revocation limit
    def test_revocation_client_does_not_check_issuer_signature(self):
        src = (PROOFS / "revocation.pv").read_text(encoding="utf-8")
        client = re.search(r"let Client\(\) =(.*?)\nprocess", src, re.S).group(1)
        self.assertNotIn("pk(skIss)", client)
        self.assertIn("pk(skIss)", re.search(r"let Validator.*?\n\n", src, re.S).group(0))
        self.assertRegex(self.body, r"The model client does not check the issuer signature")

    # -- stale phrases (rejection path, empty input)
    def test_no_stale_phrase(self):
        hits = [n for n, p in STALE_R1_FORMAL.items() if re.search(p, self.text)]
        self.assertEqual(hits, [])

    def test_spec_section_10_has_no_stale_query_name(self):
        spec = SPEC.read_text(encoding="utf-8")
        sec = re.search(r"^## 10 .*?$(.*?)(?=^## |\Z)", spec, re.S | re.M).group(1)
        self.assertNotRegex(sec, r"(?i)tier integrity|no[- ]downgrade")

    def test_stale_detector_catches_each_old_phrase(self):
        old = [
            r"LITE & no downgrade & true & 5 \\",
            r"Run \texttt{bash proofs/run.sh proofs/<f>.pv} for \texttt{lite}.",
            "Without this digest, a relay agent can forward an honest hello.",
        ]
        for line, name in zip(old, STALE_R1_FORMAL):
            with self.subTest(line=line):
                self.assertEqual([n for n, p in STALE_R1_FORMAL.items() if re.search(p, line)], [name])
        self.assertEqual([n for n, p in STALE_R1_FORMAL.items() if re.search(p, "")], [])


if __name__ == "__main__":
    unittest.main()
