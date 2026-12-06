"""W5 impl + eval section tests (stdlib only).

Run: python -I -m unittest tests/paper/test_eval.py -v   (or pytest)

Numbers in the prose of impl.tex and eval.tex must come from the data: every
group of prose lines that holds a standalone number needs a following
`% from <file>:<key>` comment, and each number must be in the cited source.
Build tests (names hold "build") run the paper build in a temp copy.
"""

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper"
DATA = PAPER / "data"
IMPL = PAPER / "sections" / "impl.tex"
EVAL = PAPER / "sections" / "eval.tex"
LOCK = ROOT / "Cargo.lock"
TMP_BASE = Path("G:/pavii-ade/.cache/tmp/papertests")
CSVS = ["attacks.csv", "equivocation.csv", "msg_overhead.csv", "ledger.csv"]
NUM = re.compile(r"(?<![A-Za-z0-9_.\-/])\d+(?:\.\d+)*(?![A-Za-z0-9_])")
FROM = re.compile(r"^\s*%\s*from\s+(.*)$")


def read(p):
    return Path(p).read_text(encoding="utf-8")


def csv_rows(name):
    """Return the data lines of a CSV with the double quotes removed."""
    lines = read(DATA / name).splitlines()
    return [l.replace('"', "") for l in lines[1:] if l.strip()]


def prose_groups(text):
    """Yield (lines, sources) for each group of prose lines followed by `% from` comments.

    Prose = lines outside command blocks (a line that starts with a backslash
    command opens a block that lasts until its brackets balance), except
    \\section, \\subsection and \\caption lines.
    """
    groups, cur, srcs = [], [], []
    depth = 0
    for line in text.splitlines():
        m = FROM.match(line)
        if m:
            srcs += [s.strip() for s in m.group(1).split(";") if s.strip()]
            continue
        if line.lstrip().startswith("%"):
            continue
        code = re.sub(r"(?<!\\)%.*", "", line)
        stripped = code.strip()
        is_prose = False
        if depth == 0 and stripped and (
            not stripped.startswith("\\")
            or re.match(r"\\(?:sub)*section|\\caption", stripped)
        ):
            is_prose = True
        if is_prose:
            if srcs:
                groups.append((cur, srcs))
                cur, srcs = [], []
            cur.append(code)
        if not is_prose or stripped.startswith("\\"):
            # `\\` is a line break, not an escape: drop it before dropping `\{` and `\}`,
            # or `...\cellfull\\}}` leaves the depth open for the rest of the file.
            bare = re.sub(r"\\[{}\[\]]", "", code.replace("\\\\", ""))
            depth += sum(bare.count(c) for c in "{[")
            depth -= sum(bare.count(c) for c in "}]")
            depth = max(depth, 0)
    groups.append((cur, srcs))
    return groups


def normalize(line):
    s = re.sub(r"(?<=\d)\\,(?=\d{3}(?!\d))", "", line)  # 21\,102 is one number
    s = s.replace("\\,", " ").replace("~", " ").replace("\\%", "%")
    s = re.sub(r"\\(?:ref|label|cite)\*?(?:\{[^}]*\})+", " ", s)
    s = re.sub(r"\\(?:sub)*section\*?", " ", s)
    s = re.sub(r"\\(?:texttt|mathrm|emph)\{([^}]*)\}", r"\1", s)
    return s


def numbers(line):
    """Standalone numbers; `4 KiB` and `64 KiB` become bytes, `16 GB` stays."""
    s = normalize(line)
    out = []
    for m in NUM.finditer(s):
        tok = m.group(0)
        if re.match(r"\s*KiB\b", s[m.end():]):
            tok = str(int(float(tok) * 1024))
        out.append(tok)
    return out


def source_ok(src, nums):
    """Check that every number is in the cited source. Return an error text or ''."""
    name, _, key = src.partition(":")
    key = key.strip()
    if name == "Cargo.lock":
        crate, _, ver = key.rpartition(" ")
        m = re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(crate), read(LOCK))
        if not m:
            return "crate %s not in Cargo.lock" % crate
        return "" if m.group(1) == ver else "%s is %s, text says %s" % (crate, m.group(1), ver)
    path = DATA / name
    if not path.is_file():
        return "missing source file %s" % name
    text = read(path)
    if name.endswith(".csv"):
        rows = [r for r in csv_rows(name) if r.startswith(key.replace('"', "") + ",")
                or r.split(",")[0] == key.replace('"', "")]
        if not rows:
            return "no CSV row for key %s in %s" % (key, name)
        pool = set(re.findall(r"\d+(?:\.\d+)*", "\n".join(rows)))
        # sizes of the bench name, such as msg/plain/256, are in the row text
        bad = [n for n in nums if n not in pool]
        return "numbers %s not in row %s of %s" % (bad, key, name) if bad else ""
    if key not in text:
        return "key %r not in %s" % (key, name)
    pool = set(re.findall(r"\d+(?:\.\d+)*", text))
    bad = [n for n in nums if n not in pool]
    return "numbers %s not in %s" % (bad, name) if bad else ""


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


def run_build_copy(name, mutate):
    bash = find_bash()
    if bash is None:
        raise unittest.SkipTest("bash not found")
    dest = TMP_BASE / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copytree(PAPER, dest / "paper", ignore=shutil.ignore_patterns("build"))
    shutil.copytree(ROOT / "scripts", dest / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    mutate(dest)
    return subprocess.run(
        [bash, str(dest / "scripts" / "build_paper.sh")],
        cwd=str(dest), capture_output=True, text=True, errors="replace", timeout=600,
    )


class TestEvalSource(unittest.TestCase):
    def setUp(self):
        self.eval = read(EVAL)
        self.impl = read(IMPL)

    def test_reads_every_csv_with_pgfplotstable(self):
        for name in CSVS:
            with self.subTest(csv=name):
                self.assertRegex(self.eval, r"\\pgfplotstableread\[[^\]]*\]\{data/%s\}" % re.escape(name))

    def test_each_csv_exists_and_is_not_empty(self):
        for name in CSVS:
            with self.subTest(csv=name):
                p = DATA / name
                self.assertTrue(p.is_file(), "missing %s" % p)
                self.assertGreater(len(csv_rows(name)), 0, "%s has no data row" % name)

    def test_measured_outcomes_sentence_replaces_the_attack_table(self):
        # Table II (the measured table) is gone: one sentence says the measured cells equal the
        # expected ones, and a `% from attacks.csv` comment keeps the data link.
        # ADR-050: paper-writing guide. The attack outcomes are now also a figure in the body
        # (fig:attacks, moved from the appendix). Its pointer sentence sits between the first
        # two sentences; the figure reads data/attacks.csv and types no outcome table by hand.
        self.assertNotIn("\\label{tab:attacks}", self.eval)
        self.assertIn(
            "Every tested cell of Table~\\ref{tab:threats} shows the measured outcome.\n"
            "Figure~\\ref{fig:attacks} shows the outcome of each scenario in each tier.\n"
            "The tested cells are thirty-five tier cells and the three L1 and L1b cells.\n"
            "The n/a and dash cells have no test.\n"
            "% from attacks.csv\n",
            self.eval,
        )
        self.assertIn("\\label{tab:threats}", read(THREAT))
        self.assertRegex(self.eval, r"\\pgfplotstableread\[[^\]]*\]\{data/attacks\.csv\}\\attackstab")
        figs = [b for b in re.findall(r"\\begin\{figure\}(.*?)\\end\{figure\}", self.eval, re.S)
                if "\\label{fig:attacks}" in b]
        self.assertEqual(len(figs), 1)
        fig = figs[0]
        self.assertIn("\\of\\attackstab", fig)
        self.assertNotIn("\\begin{tabular}", fig)
        rows = csv_table("attacks.csv")
        self.assertEqual(len(rows) % 3, 0)
        self.assertIn("\\foreach \\s in {0,...,%d}" % (len(rows) // 3 - 1), fig)
        self.assertIn("\\foreach \\t in {0,1,2}", fig)
        # no scenario id is typed by hand: the row labels come from the CSV
        self.assertNotRegex(re.sub(r"\\caption\{.*?\}\n", "", fig, flags=re.S), r"\bA\d+[ab]?\b")

    def test_l1_table_is_built_from_the_csv(self):
        self.assertIn("\\label{tab:l1}", self.eval)
        self.assertIn("\\of\\equivtab", self.eval)
        self.assertIn("\\foreach \\i in {1,2,...,%d}" % len(csv_table("equivocation.csv")), self.eval)
        # no outcome word is typed by hand in the table body
        body = self.eval[self.eval.index("\\begin{tabular}{lll}"):]
        body = body[:body.index("\\end{tabular}")]
        for w in ("passed", "blocked", "detected", "flagged"):
            self.assertNotIn(w, body)

    def test_plots_use_loaded_tables(self):
        self.assertIn("\\of\\msgtab", self.eval)
        self.assertIn("\\of\\ledgertab", self.eval)
        self.assertEqual(self.eval.count("\\addplot"), 2)  # one in each series macro
        self.assertEqual(self.eval.count("\\msgseries{"), 3)
        self.assertEqual(self.eval.count("\\ledgerseries{"), 3)

    def test_labels_and_refs_resolve(self):
        text = self.eval
        # a reference may point to a label of another section (the threat table)
        every = " ".join(read(f) for f in sorted((PAPER / "sections").glob("*.tex")))
        labels = set(re.findall(r"\\label\{([^}]*)\}", every))
        for ref in re.findall(r"\\ref\{(tab|fig):([^}]*)\}", text):
            pass
        for kind, name in re.findall(r"\\ref\{(tab|fig)[:]([^}]*)\}", text):
            self.assertIn("%s:%s" % (kind, name), labels)

    def test_no_identifying_text(self):
        for p in (IMPL, EVAL):
            low = read(p).lower()
            for bad in ("github", "http", "www.", "@", "tadepalli", "vijay", "krishna", "buckleson"):
                with self.subTest(file=p.name, bad=bad):
                    self.assertNotIn(bad, low)

    def test_lf_only(self):
        for p in (IMPL, EVAL):
            self.assertNotIn(b"\r", p.read_bytes())

    def test_every_number_has_a_source(self):
        for p in (IMPL, EVAL):
            for lines, srcs in prose_groups(read(p)):
                nums = [n for l in lines for n in numbers(l)]
                if not nums:
                    continue
                with self.subTest(file=p.name, text=" ".join(l.strip() for l in lines)[:60]):
                    self.assertTrue(srcs, "numbers %s without a from-comment" % nums)
                    # a number may be rounded from the cited timing row and column (AC3)
                    joined = normalize(" ".join(lines))
                    rounded = {m.group(1) for m in UNIT_RE.finditer(joined)
                               if any(rounds_to(m.group(1), v) for s in srcs
                                      for v in candidates(s, unit_of(m.group(2)), joined))}
                    ok_somewhere = {}
                    for n in nums:
                        errs = [source_ok(s, [n]) for s in srcs]
                        ok_somewhere[n] = n in rounded or any(e == "" for e in errs)
                    bad = [n for n, ok in ok_somewhere.items() if not ok]
                    self.assertEqual(bad, [], "not in any cited source: %s (%s)" % (bad, srcs))

    def test_unsourced_number_is_detected(self):
        # the checker itself: a number with no comment, or a wrong number, must fail
        groups = prose_groups("The median is 6167.5 ns.\n")
        self.assertTrue(any(numbers(l) and not s for lines, s in groups for l in lines))
        self.assertNotEqual(source_ok("msg_overhead.csv:msg/plain/256", ["6168.5"]), "")
        self.assertEqual(source_ok("msg_overhead.csv:msg/plain/256", ["6167.5"]), "")
        self.assertNotEqual(source_ok("msg_overhead.csv:msg/nope/1", ["1"]), "")
        self.assertNotEqual(source_ok("nofile.csv:x", ["1"]), "")
        self.assertNotEqual(source_ok("Cargo.lock:hmac 9.9.9", []), "")

    def test_prose_groups_reach_every_prose_sentence_with_a_digit(self):
        # guard against a vacuous number check: a brace miscount once hid all prose after
        # the attack table from prose_groups, so no number there was checked at all
        for p in (IMPL, EVAL):
            grouped = " ".join(" ".join(l) for l, _ in prose_groups(read(p)))
            grouped = re.sub(r"\s+", " ", grouped)
            for s in sentences(read(p)):
                if re.search(r"\d", s) and not s.startswith("\\"):
                    with self.subTest(file=p.name, sentence=s[:60]):
                        self.assertIn(s[:40], grouped)

    def test_prose_groups_close_braces_after_line_break(self):
        text = ("\\foreach \\i in {1,2}{%\n  \\xdef\\b{\\b\\c\\\\}}\n"
                "\\end{tabular}\nThe median is 6167.5 ns.\n% from msg_overhead.csv:msg/plain/256\n")
        groups = prose_groups(text)
        self.assertIn(["The median is 6167.5 ns."], [g for g, s in groups if s])

    def test_size_units(self):
        self.assertEqual(numbers("a 64\\,KiB and 4~KiB and 256 B"), ["65536", "4096", "256"])

    def test_impl_names_four_crates_and_feature(self):
        for w in ("tmcp-core", "tmcp-proto", "tmcp-ledger", "tmcp-eval", "adversary", "ProVerif"):
            self.assertIn(w, self.impl)
        self.assertIn("\\ref{sec:formal}", self.impl)

    def test_crate_versions_match_lock(self):
        lock = read(LOCK)
        for crate, ver in re.findall(r"([A-Za-z0-9]+(?:-[a-z0-9]+)*) (\d+\.\d+\.\d+)", normalize(self.impl)):
            if crate in ("tmcp-core",):
                continue
            with self.subTest(crate=crate):
                self.assertRegex(lock, r'name = "%s"\nversion = "%s"' % (re.escape(crate.lower()), re.escape(ver)))

    def test_machine_from_readme(self):
        readme = read(DATA / "msg_overhead.README.md")
        for w in ("AMD Ryzen 7 5800HS", "16 GB", "Windows 11", "rustc 1.95.0"):
            self.assertIn(w, readme)
            self.assertIn(w, self.eval)
        self.assertIn("RTT", self.eval)


# ---------------------------------------------------------------- W5 review: edge cases
SPEC = ROOT / "docs" / "spec.md"
THREAT = PAPER / "sections" / "threat.tex"
CRATES = ROOT / "crates"
TIERS = ("plain", "lite", "full")
SPEC_WORD = {"pass": "passed", "block": "blocked", "flag": "flagged", "n/a": "n/a"}
# a number in prose followed by a time or rate unit
UNIT_RE = re.compile(
    r"(\d+(?:[ ,]\d{3})*(?:\.\d+)?)\s*(ns|\$\\mu\$s|\\textmu\s*s|µs|ms|tx/s)"
)
TO_NS = {"ns": 1.0, "us": 1e3, "ms": 1e6}
TIMING_CSVS = ("msg_overhead.csv", "ledger.csv")


def csv_table(name):
    """Rows of a CSV as dicts (stdlib csv, quotes handled)."""
    import csv as _csv
    with open(DATA / name, encoding="utf-8", newline="") as f:
        return list(_csv.DictReader(f))


def prose_text(text):
    """The prose of a .tex file on one line: comments, tables and figures removed."""
    text = re.sub(r"\\begin\{(table|figure)\}.*?\\end\{\1\}", " ", text, flags=re.S)
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("%"):
            continue
        lines.append(re.sub(r"(?<!\\)%.*", "", line))
    return re.sub(r"\s+", " ", " ".join(lines))


def sentences(text):
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z\\])", prose_text(text))
    return [x.strip() for x in parts if x.strip()]


def outcomes():
    """{scenario: {tier: outcome}} from attacks.csv, in file order."""
    out = {}
    for r in csv_table("attacks.csv"):
        out.setdefault(r["scenario"], {})[r["tier"]] = r["outcome"]
    return out


def spec_table():
    """{scenario: {tier: outcome word}} from the A-rows of docs/spec.md section 9."""
    text = read(SPEC)
    sec = text[text.index("## 9 "):text.index("## 10 ")]
    out = {}
    for line in sec.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 6 and re.fullmatch(r"A\d+[a-z]?", cells[0]):
            out[cells[0]] = {t: SPEC_WORD[c] for t, c in zip(TIERS, cells[3:6])}
    return out


def unit_of(tok):
    return tok if tok in ("ns", "ms", "tx/s") else "us"


def rounds_to(text_num, value):
    """True if `value` rounds to the number as written (its decimals, or its trailing zeros)."""
    t = text_num.replace(",", "").replace(" ", "")
    if "." in t:
        d = len(t.split(".")[1])
        return abs(round(value, d) - float(t)) < 10 ** -(d + 3)
    return round(value) == int(t)


def candidates(src, unit, sentence):
    """Values (converted to `unit`) of the cited CSV row, restricted to the column that the
    unit and the wording name. Empty if the source is not a timing CSV row."""
    name, _, key = src.partition(":")
    key = key.strip().replace('"', "")
    if name not in TIMING_CSVS or not (DATA / name).is_file():
        return []
    rows = [r for r in csv_table(name) if ",".join(r.values()).startswith(key + ",")]
    vals = []
    for r in rows:
        if name == "msg_overhead.csv":
            if unit == "tx/s":
                continue
            cols = ["median_ns"] if "median" in sentence else ["median_ns", "ci_low_ns", "ci_high_ns"]
            vals += [float(r[c]) / TO_NS[unit] for c in cols]
        else:
            if unit == "tx/s":
                vals.append(float(r["batch"]) * 1e6 / float(r["p50_us"]))  # exact, not the rounded column
                continue
            if "ingest" in sentence:
                cols = ["ingest_p50_us"]
            elif "p95" in sentence:
                cols = ["p95_us"]
            else:
                cols = ["p50_us"]
            vals += [float(r[c]) * 1e3 / TO_NS[unit] for c in cols if r[c] != "nan"]
    return vals


def united_groups(text):
    """(prose text, [(number, unit)], [timing sources]) for each prose group with united numbers."""
    out = []
    for lines, srcs in prose_groups(text):
        joined = normalize(" ".join(lines))
        found = [(m.group(1), unit_of(m.group(2))) for m in UNIT_RE.finditer(joined)]
        if found:
            out.append((joined, found, [s for s in srcs if s.split(":")[0] in TIMING_CSVS]))
    return out


class TestEvalReview(unittest.TestCase):
    """Edge cases from the W5 review: outcome prose, counts, rounding, wording, crate facts."""

    def setUp(self):
        self.eval = read(EVAL)
        self.impl = read(IMPL)
        self.out = outcomes()

    # --- attacks.csv shape: the table macro takes rows i, i+1, i+2 as plain, lite, full
    def test_attacks_csv_rows_are_plain_lite_full_triplets(self):
        rows = csv_table("attacks.csv")
        self.assertGreater(len(rows), 0)
        self.assertEqual(len(rows) % 3, 0, "attacks.csv rows are not a multiple of 3")
        for i in range(0, len(rows), 3):
            trip = rows[i:i + 3]
            with self.subTest(scenario=trip[0]["scenario"]):
                self.assertEqual([r["tier"] for r in trip], list(TIERS))
                self.assertEqual(len({r["scenario"] for r in trip}), 1)
                for r in trip:
                    self.assertIn(r["outcome"], ("passed", "blocked", "flagged", "n/a"))

    def test_attacks_csv_equals_spec_section_9(self):
        spec = spec_table()
        self.assertGreater(len(spec), 0, "no A-rows parsed from docs/spec.md section 9")
        self.assertEqual(list(self.out), list(spec), "scenario set or order differs from spec")
        for sid, tiers in spec.items():
            with self.subTest(scenario=sid):
                self.assertEqual(self.out[sid], tiers)

    def test_stated_scenario_count_equals_csv(self):
        words = {"twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15}
        pat = r"\b(\d+|twelve|thirteen|fourteen|fifteen)\s+(?:attack\s+)?scenarios\b"
        for m in re.finditer(pat, prose_text(self.eval), re.I):
            n = words.get(m.group(1).lower()) or int(m.group(1))
            with self.subTest(text=m.group(0)):
                # the A-scenarios of the table, or those plus L1
                self.assertIn(n, (len(self.out), len(self.out) + 1))

    # --- outcome sentences recomputed from attacks.csv
    def test_blocks_or_flags_sentences_match_csv(self):
        seen = 0
        for tier_word in ("LITE", "FULL"):
            tier = tier_word.lower()
            for s in sentences(self.eval):
                if not re.match(r"%s blocks or flags every" % tier_word, s):
                    continue
                seen += 1
                with self.subTest(sentence=s):
                    m = re.search(r"except (.*)$", s)
                    claimed = set(re.findall(r"A\d+[a-z]?", m.group(1))) if m else set()
                    passed = {k for k, v in self.out.items() if v[tier] == "passed"}
                    self.assertEqual(claimed, passed, "%s exceptions differ from attacks.csv" % tier)
                    na = {k for k, v in self.out.items() if v[tier] == "n/a"}
                    if "applicable" not in s:
                        self.assertEqual(na, set(), "%s has n/a rows; say 'applicable'" % tier)
        self.assertGreaterEqual(seen, 1, "no 'blocks or flags every' sentence found")

    def test_plain_sentence_matches_csv(self):
        hits = [s for s in sentences(self.eval) if re.match(r"Plain MCP passes every", s)]
        for s in hits:
            with self.subTest(sentence=s):
                bad = {k for k, v in self.out.items() if v["plain"] not in ("passed", "n/a")}
                self.assertEqual(bad, set())
                if "applies" not in s and "applicable" not in s:
                    self.assertFalse(any(v["plain"] == "n/a" for v in self.out.values()))

    def test_named_scenario_outcomes_match_csv(self):
        verbs = {"flagged": "flagged", "blocked": "blocked", "passes": "passed", "passed": "passed"}
        checked = 0
        for s in sentences(self.eval):
            for m in re.finditer(r"\b(A\d+[a-z]?) (?:is )?(flagged|blocked|passes|passed)\b", s):
                sid, verb = m.group(1), verbs[m.group(2)]
                self.assertIn(sid, self.out, "unknown scenario %s" % sid)
                tl = [t for w, t in (("LITE", "lite"), ("FULL", "full")) if re.search(r"\b[Ii]n %s\b" % w, s)]
                tl = tl or [t for t in ("lite", "full") if self.out[sid][t] != "n/a"]
                for t in tl:
                    checked += 1
                    with self.subTest(sentence=s, tier=t):
                        self.assertEqual(self.out[sid][t], verb)
        self.assertGreater(checked, 0)

    def test_equivocation_prose_matches_csv(self):
        rows = csv_table("equivocation.csv")
        self.assertEqual(
            [(r["anchor"], r["variant"], r["outcome"]) for r in rows],
            [("translog", "one-client", "detected"),
             ("translog", "two-clients", "passed"),
             ("ledger", "f-faulty", "blocked"),
             ("ledger", "f+1-one-client", "detected"),
             ("ledger", "f+1-two-clients", "passed")],
        )
        p = prose_text(self.eval)
        # f faulty: the quorum blocks; both clients end in the same state
        self.assertIn("With at most $f$ faulty validators, the ledger quorum blocks the split.", p)
        self.assertIn("both clients end in the same state", p)
        # f+1 double signers: only detected, only if one client sees both headers
        self.assertIn("With $f+1$ double signers, the ledger only detects the split.", p)
        self.assertIn("This case is outside the threat model.", p)
        self.assertIn("Detection needs one client that sees both headers", p)
        signers = re.findall(r"\d+", rows[3]["evidence"])
        self.assertIn("names validators " + " and ".join(signers), p)
        self.assertIn("The stateful log reports a fork with evidence only to a client that holds two operator-signed heads of the same size.", p)
        self.assertIn("The client rejects a view of another size and gives no evidence.", p)
        self.assertIn("Two isolated clients accept with either anchor in the detect cases.", p)
        # the old claims are gone
        self.assertNotIn("the attack passes", p)
        self.assertNotIn("the outcome is", p)

    def test_attack_outcomes_equal_the_threat_table(self):
        """The sentence 'measured outcomes equal expected outcomes' holds: threat.tex rows
        (pass/block/flag/n/a) equal attacks.csv for every scenario and tier."""
        word = {"pass": "passed", "block": "blocked", "flag": "flagged", "n/a": "n/a"}
        expected = {}
        for line in read(THREAT).splitlines():
            cells = [c.strip() for c in line.rstrip("\\ \t").split("&")]
            if len(cells) == 6 and re.fullmatch(r"A\d+[a-z]?", cells[0]):
                expected[cells[0]] = {t: word[c] for t, c in zip(TIERS, cells[3:6])}
        self.assertGreater(len(expected), 0, "no A-rows parsed from threat.tex")
        self.assertEqual(list(self.out), list(expected), "scenario set or order differs from threat.tex")
        for sid, tiers in expected.items():
            with self.subTest(scenario=sid):
                self.assertEqual(self.out[sid], tiers)

    def test_a4_prose_names_the_mechanism(self):
        p = prose_text(self.eval)
        self.assertIn("In LITE, A4 is flagged: the host asks the user, and the secret stays at A only because the scripted user denies.", p)
        self.assertIn("FULL blocks A4 by taint policy and does not ask.", p)
        self.assertEqual((self.out["A4"]["lite"], self.out["A4"]["full"]), ("flagged", "blocked"))

    # --- plots and the handshake table read the rows their legend names
    def test_plot_offsets_select_the_named_rows(self):
        msg = csv_table("msg_overhead.csv")
        offs = re.findall(r"\\msgseries\{(\d+)\}", self.eval)
        self.assertEqual(len(offs), 3)
        for off, tier in zip(offs, TIERS):
            rows = msg[int(off):int(off) + 3]
            with self.subTest(series=tier):
                self.assertEqual([r["bench"] for r in rows],
                                 ["msg/%s/%d" % (tier, s) for s in (256, 4096, 65536)])
        led = csv_table("ledger.csv")
        legend = [("ledger", "4"), ("ledger", "13"), ("translog", "1")]
        offs = re.findall(r"\\ledgerseries\{(\d+)\}", self.eval)
        self.assertEqual(len(offs), 3)
        for off, (sysname, n) in zip(offs, legend):
            rows = led[int(off):int(off) + 4]
            with self.subTest(series=(sysname, n)):
                self.assertEqual([(r["system"], r["n"], r["batch"]) for r in rows],
                                 [(sysname, n, b) for b in ("1", "10", "100", "1000")])
        self.assertIn("\\legend{Ledger $N=4$,Ledger $N=13$,Translog}", self.eval)

    def test_handshake_sentence_round_trips_from_msg_overhead(self):
        # Table IV is folded into one sentence: both medians come from the handshake rows
        self.assertNotIn("tab:hs", self.eval)
        m = re.search(r"One handshake, both sides, costs a median of ([\d.]+)\\,\$\\mu\$s \(LITE\) and "
                      r"([\d.]+)\\,\$\\mu\$s \(FULL\)", self.eval)
        self.assertTrue(m, "handshake sentence missing")
        rows = {r["bench"]: float(r["median_ns"]) for r in csv_table("msg_overhead.csv")}
        for num, bench in zip(m.groups(), ("handshake/lite", "handshake/full")):
            with self.subTest(bench=bench):
                self.assertTrue(rounds_to(num, rows[bench] / 1e3))
        self.assertIn("% from msg_overhead.csv:handshake/lite; msg_overhead.csv:handshake/full", self.eval)

    # --- numbers with units round-trip from the cited row and column, in source order
    def test_united_numbers_round_trip_from_cited_column(self):
        for p in (IMPL, EVAL):
            for joined, found, srcs in united_groups(read(p)):
                if not srcs:
                    continue
                for num, unit in found:
                    with self.subTest(text=joined.strip()[:70], number=num):
                        ok = any(rounds_to(num, v) for s in srcs for v in candidates(s, unit, joined))
                        self.assertTrue(ok, "%s %s does not round from %s" % (num, unit, srcs))

    def test_united_numbers_follow_source_order(self):
        # n numbers with n sources: the i-th number comes from the i-th source (no swapped tiers)
        for p in (IMPL, EVAL):
            for joined, found, srcs in united_groups(read(p)):
                if len(found) != len(srcs) or len(found) < 2:
                    continue
                for (num, unit), s in zip(found, srcs):
                    with self.subTest(text=joined.strip()[:70], number=num, src=s):
                        self.assertTrue(any(rounds_to(num, v) for v in candidates(s, unit, joined)))

    def test_round_trip_checker_rejects_bad_rounding(self):
        med = lambda u: candidates("msg_overhead.csv:msg/plain/256", u, "the median")
        self.assertTrue(any(rounds_to("6.2", v) for v in med("us")))
        self.assertTrue(any(rounds_to("6167.5", v) for v in med("ns")))
        self.assertFalse(any(rounds_to("6.3", v) for v in med("us")))
        self.assertFalse(any(rounds_to("6168.5", v) for v in med("ns")))
        tps = candidates("ledger.csv:translog,1,1000", "tx/s", "")
        # 1000 / 44406 us = 22519.479: the integer is 22519, and the rounded column (22519.5)
        # must not make 22520 or a rounding to tens acceptable
        self.assertTrue(any(rounds_to("22519", v) for v in tps))
        self.assertTrue(any(rounds_to("22 519", v) for v in tps))
        self.assertFalse(any(rounds_to("22520", v) for v in tps))
        self.assertFalse(any(rounds_to("22 520", v) for v in tps))
        self.assertFalse(any(rounds_to("22500", v) for v in tps))
        self.assertFalse(any(rounds_to("22000", v) for v in tps))
        self.assertFalse(any(rounds_to("22530", v) for v in tps))
        t13 = candidates("ledger.csv:ledger,13,1000", "tx/s", "")  # 1457.477
        self.assertTrue(any(rounds_to("1457", v) for v in t13))
        self.assertFalse(any(rounds_to("1458", v) for v in t13))
        # column confusion: 654 is the ingest of ledger,13,1000, not its p50
        self.assertFalse(any(rounds_to("654", v) for v in candidates("ledger.csv:ledger,13,1000", "us", "p50")))
        self.assertTrue(any(rounds_to("654", v) for v in candidates("ledger.csv:ledger,13,1000", "us", "ingest")))
        self.assertTrue(any(rounds_to("2.2", v) for v in candidates("ledger.csv:ledger,13,1", "ms", "p50")))
        # key boundary: ledger,4,1 must not match ledger,4,10 or ledger,4,100
        self.assertEqual(candidates("ledger.csv:ledger,4,1", "us", "p50"), [679.0])
        self.assertEqual(candidates("missing.csv:x", "us", ""), [])
        self.assertEqual(candidates("ledger.csv:ledger,99,1", "us", ""), [])

    def test_unit_regex_reads_tex_units(self):
        got = [(m.group(1), unit_of(m.group(2))) for m in UNIT_RE.finditer(
            "6.2 $\\mu$s, 2.1 ms, 21\\,102 tx/s, 111453.8 ns, 3872 tx/s")]
        self.assertEqual(got[0], ("6.2", "us"))
        self.assertEqual(got[1], ("2.1", "ms"))
        self.assertIn(("111453.8", "ns"), got)
        self.assertIn(("3872", "tx/s"), got)

    # --- AC3: readable units in prose
    def test_no_raw_nanosecond_or_fractional_rate_digits_in_prose(self):
        for s in sentences(self.eval):
            for m in UNIT_RE.finditer(s):
                num, unit = m.group(1).replace(",", "").replace(" ", ""), unit_of(m.group(2))
                with self.subTest(sentence=s[:70], number=m.group(0)):
                    if unit == "ns":
                        self.assertLess(float(num), 1000, "write microseconds, not %s" % m.group(0))
                    if unit == "tx/s":
                        self.assertNotIn(".", num, "round tx/s to an integer: %s" % m.group(0))

    # --- AC2: finality is an estimate; AC4: no claim without a number
    def test_finality_is_an_estimate(self):
        hits = [s for s in sentences(self.eval) if "RTT" in s]
        self.assertTrue(hits, "no finality sentence")
        for s in hits:
            with self.subTest(sentence=s):
                self.assertRegex(s.lower(), r"estimat|analytic|not measured|assum")

    def test_no_unquantified_claims(self):
        for p in (IMPL, EVAL):
            low = prose_text(read(p)).lower()
            for bad in ("practical", "negligible", "scales", "scalable", "efficient",
                        "lightweight", "low overhead", "small overhead", "cheap"):
                with self.subTest(file=p.name, word=bad):
                    self.assertNotIn(bad, low)

    # --- AC1: impl facts parsed from the code
    def test_adversary_feature_off_by_default_and_only_eval_enables_it(self):
        proto = read(CRATES / "tmcp-proto" / "Cargo.toml")
        feats = proto[proto.index("[features]"):]
        nxt = re.search(r"\n\[", feats[1:])
        feats = feats[:nxt.start() + 1] if nxt else feats
        self.assertRegex(feats, r"(?m)^adversary\s*=\s*\[\s*\]")
        m = re.search(r"(?m)^default\s*=\s*\[([^\]]*)\]", feats)
        self.assertTrue(m is None or "adversary" not in m.group(1))
        enablers = sorted(c.name for c in CRATES.iterdir()
                          if (c / "Cargo.toml").is_file()
                          and re.search(r'features\s*=\s*\[[^\]]*"adversary"', read(c / "Cargo.toml")))
        self.assertEqual(enablers, ["tmcp-eval"])
        self.assertNotIn('"adversary"', read(ROOT / "Cargo.toml"))

    def test_forbid_unsafe_claim_names_only_forbidding_crates(self):
        forbids = {c.name for c in CRATES.iterdir()
                   if (c / "src" / "lib.rs").is_file()
                   and "#![forbid(unsafe_code)]" in read(c / "src" / "lib.rs")}
        self.assertIn("tmcp-core", forbids)
        last = []
        for s in re.split(r"(?<=\.)\s+", prose_text(self.impl)):
            names = re.findall(r"tmcp-[a-z]+", s)
            last = names or last
            if re.search(r"forbid", s, re.I):
                with self.subTest(sentence=s):
                    self.assertNotRegex(s, r"(?i)\b(all|every|each|the four|both) (crates?|of them)\b")
                    for n in last:
                        self.assertIn(n, forbids, "%s does not forbid unsafe code" % n)

    def test_hkdf_built_on_hmac_without_hkdf_crate(self):
        self.assertNotRegex(read(LOCK), r'name = "hkdf"')
        crypto = read(CRATES / "tmcp-core" / "src" / "crypto.rs")
        self.assertIn("pub fn hkdf_sha256", crypto)
        self.assertIn("use hmac::", crypto)
        self.assertIn("HKDF-SHA256", self.impl)

    def test_impl_crate_list_equals_workspace(self):
        ws = read(ROOT / "Cargo.toml")
        members = re.findall(r'"crates/([^"]+)"', re.search(r"members\s*=\s*\[([^\]]*)\]", ws).group(1))
        self.assertEqual(sorted(members),
                         sorted(set(re.findall(r"\\texttt\{(tmcp-[a-z]+)\}", self.impl))))
        words = {"two": 2, "three": 3, "four": 4, "five": 5}
        m = re.search(r"workspace of (\w+) crates", self.impl)
        self.assertTrue(m, "impl.tex does not state the crate count")
        self.assertEqual(words.get(m.group(1), m.group(1)), len(members))


class TestEvalBuild(unittest.TestCase):
    """Empty and missing CSV: pgfplotstableread must stop the build with a non-zero exit."""

    def test_build_fails_on_empty_csv(self):
        def mutate(dest):
            # attacks.csv is read with header=false and no longer feeds a table; ledger.csv (header row) is read by the build
            (dest / "paper" / "data" / "ledger.csv").write_text("", encoding="utf-8")
        r = run_build_copy("eval-empty-csv", mutate)
        self.assertNotEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])

    def test_build_fails_on_missing_csv(self):
        def mutate(dest):
            (dest / "paper" / "data" / "ledger.csv").unlink()
        r = run_build_copy("eval-missing-csv", mutate)
        self.assertNotEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])


def git_show(rev_path):
    exe = shutil.which("git")
    if exe is None:
        return None
    r = subprocess.run([exe, "show", rev_path], cwd=str(ROOT), capture_output=True)
    return r.stdout.decode("utf-8") if r.returncode == 0 else None


def csv_parse(text):
    import csv, io
    return list(csv.reader(io.StringIO(text)))


SCEN_A = CRATES / "tmcp-eval" / "src" / "scenarios_a.rs"
SPEC_TABLE_RS = CRATES / "tmcp-eval" / "tests" / "spec_table.rs"
A4_LITE_EVIDENCE = "asked CrossServerFlow, scripted user denied: CrossServerBlocked"


class TestR1E3Review(unittest.TestCase):
    """R1-E3 review (diff + AC only): only the A4 LITE row changed, to flagged with the
    scripted-deny evidence; the code emits exactly that row; the spec_table change keeps
    every attack row checked."""

    @classmethod
    def setUpClass(cls):
        cls.rows = csv_parse(read(DATA / "attacks.csv"))

    def test_only_the_a4_lite_row_differs_from_the_base(self):
        base = git_show("63d063e:paper/data/attacks.csv")
        if base is None:
            self.skipTest("base attacks.csv not reachable")
        old = csv_parse(base)
        self.assertEqual(old[0], self.rows[0])
        self.assertEqual(len(old), len(self.rows))
        diff = [(o, n) for o, n in zip(old, self.rows) if o != n]
        self.assertEqual(len(diff), 1, diff)
        o, n = diff[0]
        self.assertEqual((o[0], o[1], o[2]), ("A4", "lite", "blocked"))
        self.assertEqual((n[0], n[1], n[2]), ("A4", "lite", "flagged"))
        self.assertEqual(o[3], n[3], "mechanism unchanged")
        self.assertEqual(n[4], A4_LITE_EVIDENCE)

    def test_a4_rows_and_spec_cells(self):
        a4 = {r[1]: r for r in self.rows[1:] if r[0] == "A4"}
        self.assertEqual(sorted(a4), ["full", "lite", "plain"])
        self.assertEqual({t: a4[t][2] for t in a4}, {"plain": "passed", "lite": "flagged", "full": "blocked"})
        spec = read(SPEC)
        m = re.search(r"^\| A4 \| ([^|]*) \| ([^|]*) \| (\w+) \| (\w+) \| (\w+) \|$", spec, re.M)
        self.assertIsNotNone(m)
        self.assertEqual([SPEC_WORD[x] for x in m.group(3, 4, 5)], ["passed", "flagged", "blocked"])
        for r in a4.values():
            self.assertEqual(r[3], m.group(2).strip())

    def test_code_emits_the_committed_evidence_and_flagged(self):
        code = read(SCEN_A)
        body = code[code.index("fn a4(tier: Tier)"):]
        body = body[:body.index("\nfn ", 10)]
        lite = body[body.index("Tier::Lite"):body.index("Tier::Full")]
        self.assertRegex(lite, r"Outcome::Flagged,\s*\"" + re.escape(A4_LITE_EVIDENCE) + "\"")
        self.assertNotIn("Outcome::Blocked", lite)
        self.assertIn('("A4", P, F, B)', code)
        self.assertIn('outcome("A4", Tier::Lite), Outcome::Flagged', code)

    def test_flag_is_counted_only_after_exactly_one_question(self):
        # rejection path: no question or more than one question must not yield Flagged
        code = read(SCEN_A)
        lite = code[code.index("fn a4(tier: Tier)"):]
        lite = lite[lite.index("Tier::Lite"):lite.index("Tier::Full")]
        i_q = lite.index("client.prompt.asked.len() != 1")
        i_f = lite.index("Outcome::Flagged")
        self.assertLess(i_q, i_f)

    def test_csv_has_unique_scenario_tier_pairs_and_five_fields(self):
        pairs = [(r[0], r[1]) for r in self.rows[1:]]
        self.assertEqual(len(pairs), len(set(pairs)))
        self.assertTrue(all(len(r) == 5 for r in self.rows))
        self.assertTrue(all(r[4].strip() for r in self.rows[1:]), "empty evidence")
        self.assertEqual(len(self.rows[1:]) % 3, 0)

    def test_spec_table_still_checks_every_attack_row(self):
        rs = read(SPEC_TABLE_RS)
        # the count check that ties the CSV to the spec stays
        self.assertIn("assert_eq!(\n        csv.len(),\n        checked,", rs)
        # only the equivocation rows are skipped
        skip = re.search(r"if (id == .*?) \{\s*continue;", rs, re.S).group(1)
        self.assertEqual(sorted(re.findall(r'"(\w+)"', skip)), ["L1", "L1b"])
        # the table cut keeps the attack table: the first '|' block of section 9 holds every
        # A-row of the spec and stops before the equivocation.csv table
        sec9 = read(SPEC).split("\n## 9 ", 1)[1].split("\n## 10 ", 1)[0]
        lines = sec9.splitlines()
        start = next(i for i, l in enumerate(lines) if l.startswith("|"))
        block = []
        for l in lines[start:]:
            if not l.startswith("|"):
                break
            block.append(l)
        ids = [l.strip("|").split("|")[0].strip() for l in block[2:]]
        all_a = re.findall(r"^\| (A\d+[ab]?) \|", sec9, re.M)
        self.assertEqual([i for i in ids if i.startswith("A")], all_a)
        self.assertNotIn("anchor", ids)
        csv_ids = sorted({r[0] for r in self.rows[1:]})
        self.assertEqual(csv_ids, sorted(all_a))

    def test_l1b_skip_is_covered_by_an_equivocation_check(self):
        # the comment says the equivocation rows are checked against equivocation.csv; a
        # skipped L1b must then be read by another test in this file.
        rs = read(SPEC_TABLE_RS)
        tests = re.split(r"#\[test\]", rs)[1:]
        other = [t for t in tests if "spec_section_9_matches_the_committed_attack_tables" not in t]
        self.assertTrue(any('"L1b"' in t for t in other), "L1b is skipped and checked nowhere")

    def test_helpers_edge_inputs(self):
        self.assertEqual(csv_parse(""), [])
        self.assertIsNone(git_show("no-such-rev-xyz:nothing"))


LEDGER_BENCH = CRATES / "tmcp-eval" / "src" / "bin" / "ledger_bench.rs"
CHAIN_RS = CRATES / "tmcp-ledger" / "src" / "chain.rs"
SCEN_B = CRATES / "tmcp-eval" / "src" / "scenarios_b.rs"
HARNESS = CRATES / "tmcp-eval" / "src" / "harness.rs"


def rust_fn(src, name):
    """Body of `fn name` up to the next top-level item (stdlib only, enough for these files)."""
    i = src.index("fn %s(" % name)
    rest = src[i:]
    m = re.search(r"\n[ \t]*(?:pub )?fn |\n[ \t]*///|\n[ \t]*#\[|\nstruct |\nimpl ", rest[1:])
    return rest if m is None else rest[:m.start() + 1]


def timed_region(body):
    """Code between the first `let t = Instant::now();` and `let elapsed = us(t);`."""
    a = body.index("let t = Instant::now();")
    return body[a:body.index("let elapsed = us(t);", a)]


def exact_rate(row):
    return int(row["batch"]) * 1e6 / int(row["p50_us"])


def threat_row(sid):
    for line in read(THREAT).splitlines():
        cells = [c.strip() for c in line.rstrip("\\ \t").split("&")]
        if len(cells) == 6 and cells[0] == sid:
            return cells
    return None


class TestR1EvalTimingL1Review(unittest.TestCase):
    """R1 review of the eval diffs (attacks/L1 prose, timing prose) against the data and code."""

    @classmethod
    def setUpClass(cls):
        cls.eval = read(EVAL)
        cls.led = {(r["system"], r["n"], r["batch"]): r for r in csv_table("ledger.csv")}
        cls.equiv = {(r["anchor"], r["variant"]): r for r in csv_table("equivocation.csv")}

    # --- "in every cell": the L1 and L1b rows of tab:threats against equivocation.csv
    def test_l1_and_l1b_cells_equal_equivocation_csv(self):
        word = {"detect": "detected", "block": "blocked"}
        l1, l1b = threat_row("L1"), threat_row("L1b")
        self.assertIsNotNone(l1, "no L1 row in tab:threats")
        self.assertIsNotNone(l1b, "no L1b row in tab:threats")
        claims = {}
        for cells, variants in ((l1, {"translog": "one-client", "ledger": "f-faulty"}),
                                (l1b, {"ledger": "f+1-one-client"})):
            for c in cells[3:6]:
                m = re.fullmatch(r"(translog|ledger): (detect|block)(\\textsuperscript\{a\})?", c)
                if not m:
                    self.assertEqual(c, "---", "unexpected cell %r" % c)
                    continue
                anchor, w, foot = m.groups()
                claims[(anchor, variants[anchor])] = word[w]
                if foot:  # footnote a: two isolated clients accept
                    two = "two-clients" if anchor == "translog" else "f+1-two-clients"
                    claims[(anchor, two)] = "passed"
        # every equivocation.csv row is claimed by exactly one cell or footnote, and agrees
        self.assertEqual(set(claims), set(self.equiv))
        for k, v in claims.items():
            with self.subTest(row=k):
                self.assertEqual(self.equiv[k]["outcome"], v)

    def test_dash_cells_have_no_row_and_na_cells_are_not_run(self):
        # The "every cell" sentence: a dash cell has no CSV row at all, and an n/a cell is
        # emitted by Report::na() without running anything (evidence "-"). Only the other
        # cells are measured.
        self.assertEqual(threat_row("L1")[3], "---")
        self.assertEqual(threat_row("L1b")[3:5], ["---", "---"])
        na = [r for r in csv_table("attacks.csv") if r["outcome"] == "n/a"]
        self.assertEqual(sorted((r["scenario"], r["tier"]) for r in na),
                         [("A10", "lite"), ("A10", "plain"), ("A9", "lite"), ("A9", "plain")])
        self.assertTrue(all(r["evidence"] == "-" for r in na))
        self.assertIn('Self::new(Outcome::NotApplicable, "-")', read(HARNESS))
        measured = [r for r in csv_table("attacks.csv") if r["outcome"] != "n/a"]
        self.assertEqual(len(measured), 35)

    # --- L1 prose against the scenario code
    def test_f_faulty_second_header_has_quorum_minus_one_votes(self):
        body = rust_fn(read(SCEN_B), "l1_ledger_f_faulty")
        a = re.search(r"a\.votes = vec!\[(.*?)\];", body).group(1)
        b = re.search(r"b\.votes = vec!\[(.*?)\];", body).group(1)
        # N = 4, f = 1, quorum 3: A gets 3 votes, B gets 2 (validator 0 twice, honest 3)
        self.assertEqual(re.findall(r"(sign|honest)\((\d)", a),
                         [("sign", "0"), ("honest", "1"), ("honest", "2")])
        self.assertEqual(re.findall(r"(sign|honest)\((\d)", b), [("sign", "0"), ("honest", "3")])
        self.assertIn("LightError::NotFinal", body)
        self.assertIn("the clients did not end in the same state", body)

    def test_f1_double_signers_are_0_and_1(self):
        src = read(SCEN_B)
        body = rust_fn(src, "l1_f1_blocks")
        self.assertEqual(re.findall(r"sign\((\d), &a\)", body), ["0", "1"])
        self.assertEqual(re.findall(r"sign\((\d), &b\)", body), ["0", "1"])
        self.assertIn("double_signers: vec![0, 1]", rust_fn(src, "l1_ledger_f1_one_client"))
        self.assertIn("names validators 0 and 1", prose_text(self.eval))

    def test_translog_fork_is_same_size(self):
        # "detects a same-size fork": the scenario builds two views of equal size
        body = rust_fn(read(SCEN_B), "translog_views")
        self.assertIn("sth1.size != sth2.size || sth1.root == sth2.root", body)
        self.assertEqual(self.equiv[("translog", "one-client")]["evidence"],
                         "Fork, both STHs of size 2")

    # --- tx/s: integer = round(batch / p50) from the exact cells, not from the rounded column
    def test_tx_per_s_in_prose_rounds_from_exact_batch_over_p50(self):
        seen = 0
        for joined, found, srcs in united_groups(self.eval):
            rates = [n for n, u in found if u == "tx/s"]
            led_srcs = [s for s in srcs if s.startswith("ledger.csv:")]
            if not rates:
                continue
            self.assertEqual(len(rates), len(led_srcs), joined[:80])
            for num, src in zip(rates, led_srcs):
                key = tuple(src.split(":", 1)[1].strip().split(","))
                exact = exact_rate(self.led[key])
                seen += 1
                with self.subTest(number=num, src=src, exact=round(exact, 3)):
                    self.assertEqual(int(num.replace(" ", "").replace(",", "")), round(exact))
        self.assertEqual(seen, 3)

    def test_exact_rate_checker_both_sides_of_the_half(self):
        row = lambda b, p: {"batch": str(b), "p50_us": str(p)}
        self.assertEqual(round(exact_rate(row(1000, 686117))), 1457)  # 1457.477
        self.assertNotEqual(round(exact_rate(row(1000, 686117))), 1458)
        self.assertEqual(round(exact_rate(row(1000, 44406))), 22519)  # 22519.479
        self.assertEqual(round(exact_rate(row(1000, 252071))), 3967)
        self.assertEqual(exact_rate(row(1, 1)), 1e6)
        with self.assertRaises(ZeroDivisionError):
            exact_rate(row(1, 0))

    def test_n7_and_n10_lie_between_n4_and_n13_at_every_batch(self):
        self.assertIn("$N=7$ and $N=10$ lie between these curves.", self.eval)
        for b in ("1", "10", "100", "1000"):
            p = {n: int(self.led[("ledger", n, b)]["p50_us"]) for n in ("4", "7", "10", "13")}
            with self.subTest(batch=b):
                self.assertTrue(p["4"] < p["7"] < p["13"], p)
                self.assertTrue(p["4"] < p["10"] < p["13"], p)

    # --- timed-region sentences against ledger_bench.rs, statement by statement
    def test_ledger_timed_region_is_propose_votes_is_final_append(self):
        self.assertIn("The ledger time covers the proposal, the votes of all $N$ validators, "
                      "the finality check and the append.", self.eval)
        region = timed_region(rust_fn(read(LEDGER_BENCH), "ledger_row"))
        order = [region.index(s) for s in ("propose(", ".vote(", "is_final(", "append(")]
        self.assertEqual(order, sorted(order))
        for s in ("Chain::new", "Validator::new", "LightProof", "LightClient", "Tx::new_revoke"):
            with self.subTest(untimed=s):
                self.assertNotIn(s, region)

    def test_translog_timed_region_is_verify_append_then_sth(self):
        self.assertIn("The log time covers one signature check, one canonical encoding and one append "
                      "for each transaction, then the Merkle root and the tree-head signature.", self.eval)
        region = timed_region(rust_fn(read(LEDGER_BENCH), "translog_row"))
        loop = region[region.index("for tx in"):region.index("log.sth(")]
        self.assertIn("tx.verify(", loop)
        self.assertIn("log.append(", loop)
        # the leaf is canonicalised inside the timer (the paper sentence does not name it)
        self.assertIn("tx.leaf()", loop)
        self.assertEqual(region.count(".sth("), 1)
        for s in ("prove(", "verify_sth", "consistency(", "fixture.run", "verify_inclusion"):
            with self.subTest(untimed=s):
                self.assertNotIn(s, region)

    def test_ingest_timers_wrap_one_ingest_each(self):
        src = read(LEDGER_BENCH)
        led = rust_fn(src, "ledger_row")
        after = led[led.index("let elapsed = us(t);"):]
        t = after[after.index("let t = Instant::now();"):after.index("let ingest = us(t);")]
        self.assertEqual(t.count(".ingest("), 1)
        self.assertNotIn("LightClient::new", t)  # fresh client built outside the timer
        run = src[src.index("fn run(&self)"):src.index("fn translog_row")]
        t = run[run.index("let t = Instant::now();"):run.index("(us(t), client)")]
        self.assertEqual(t.count(".ingest("), 1)
        self.assertIn("&self.cons", t)  # the timed log ingest carries the consistency proof
        self.assertNotIn("\"prime\"", t)  # priming is before the timer

    def test_n_plus_2_tx_root_and_n_plus_1_tx_signature_counts(self):
        src = read(CHAIN_RS)
        check = rust_fn(src, "check_block")
        self.assertEqual(check.count("tx_root(&b.txs)"), 1)
        self.assertIn("t.verify(&self.keys)", check)
        self.assertIn("chain.check_block(b)", rust_fn(src, "vote"))
        self.assertIn("self.check_block(&b)", rust_fn(src, "append"))
        prop = rust_fn(src, "propose")
        self.assertIn("tx_root(&txs)", prop)
        self.assertNotIn("verify(", prop)  # the proposal computes the root, checks no signature
        self.assertNotIn("check_block", rust_fn(src, "is_final"))
        p = prose_text(self.eval)
        self.assertIn("only three of the $N+2$ transaction-root computations are on the critical path", p)
        self.assertIn("once for each validator vote and once more at append", p)

    def test_ingest_sentence_uses_the_batch_1_ingest_column(self):
        m = re.search(r"A client ingests one entry of a batch of 1 in (\d+)\\,\$\\mu\$s \(ledger, \$N=4\$\), "
                      r"(\d+)\\,\$\\mu\$s \(ledger, \$N=13\$\) and (\d+)\\,\$\\mu\$s \(log\)", self.eval)
        self.assertTrue(m, "ingest sentence missing")
        want = [self.led[k]["ingest_p50_us"] for k in
                (("ledger", "4", "1"), ("ledger", "13", "1"), ("translog", "1", "1"))]
        self.assertEqual(list(m.groups()), want)
        # column confusion: none of them is the p50 of the same row
        self.assertNotIn(self.led[("ledger", "4", "1")]["p50_us"], m.groups())


if __name__ == "__main__":
    unittest.main()
