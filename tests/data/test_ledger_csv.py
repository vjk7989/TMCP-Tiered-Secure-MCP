#!/usr/bin/env python3
"""E4: checks for paper/data/ledger.csv and ledger.README.md (ledger vs translog bench).

Run: python -I tests/data/test_ledger_csv.py -v
"""
import csv
import io
import math
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DATA = os.path.join(ROOT, "paper", "data")
CSV_PATH = os.path.join(DATA, "ledger.csv")
README = os.path.join(DATA, "ledger.README.md")

HEADER = "system,n,batch,p50_us,p95_us,tx_per_s,ingest_p50_us"
NS = [4, 7, 10, 13]
BATCHES = [1, 10, 100, 1000]


def parse(text):
    """Header line + list of typed row dicts. Raises ValueError on any malformed field."""
    lines = text.splitlines()
    if not lines:
        raise ValueError("empty csv")
    header = lines[0]
    rows = []
    for rec in csv.DictReader(io.StringIO(text)):
        if None in rec or any(v is None or v == "" for v in rec.values()):
            raise ValueError("bad field count: %r" % rec)
        rows.append({
            "system": rec["system"],
            "n": int(rec["n"]),
            "batch": int(rec["batch"]),
            "p50": int(rec["p50_us"]),
            "p95": int(rec["p95_us"]),
            "tps": float(rec["tx_per_s"]),
            "ingest": float(rec["ingest_p50_us"]),
        })
    return header, lines, rows


def tps_ok(r):
    expect = r["batch"] / (max(r["p50"], 1) / 1e6)
    return abs(r["tps"] - expect) <= 0.01 * expect


class TestParser(unittest.TestCase):
    """Edge cases of the checker itself: it must reject what the data tests rely on."""

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            parse("")

    def test_missing_field_rejected(self):
        with self.assertRaises(ValueError):
            parse(HEADER + "\nledger,4,1,10,20,100000.0\n")

    def test_non_numeric_rejected(self):
        with self.assertRaises(ValueError):
            parse(HEADER + "\nledger,4,1,ten,20,100000.0,5\n")

    def test_nan_parses_as_nan(self):
        _, _, rows = parse(HEADER + "\ntranslog,1,1,10,10,100000.0,nan\n")
        self.assertTrue(math.isnan(rows[0]["ingest"]))

    def test_tps_tolerance_both_sides(self):
        base = {"batch": 10, "p50": 100}  # exact 100000
        self.assertTrue(tps_ok(dict(base, tps=100999.0)))
        self.assertTrue(tps_ok(dict(base, tps=99001.0)))
        self.assertFalse(tps_ok(dict(base, tps=101001.0)))
        self.assertFalse(tps_ok(dict(base, tps=98999.0)))


class TestLedgerCsv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CSV_PATH, encoding="utf-8", newline="") as f:
            cls.text = f.read()
        cls.header, cls.lines, cls.rows = parse(cls.text)
        cls.ledger = {(r["n"], r["batch"]): r for r in cls.rows if r["system"] == "ledger"}
        cls.trans = {r["batch"]: r for r in cls.rows if r["system"] == "translog"}

    def test_exact_header(self):
        self.assertEqual(self.header, HEADER)

    def test_line_count(self):
        self.assertEqual(len(self.lines), 21)
        self.assertEqual(len(self.rows), 20)
        self.assertTrue(self.text.endswith("\n"))
        self.assertNotIn("\r", self.text)

    def test_systems_known(self):
        self.assertEqual({r["system"] for r in self.rows}, {"ledger", "translog"})

    def test_ledger_pairs_once(self):
        keys = [(r["n"], r["batch"]) for r in self.rows if r["system"] == "ledger"]
        self.assertEqual(len(keys), 16)
        self.assertEqual(sorted(keys), sorted((n, b) for n in NS for b in BATCHES))

    def test_translog_batches_once(self):
        tl = [r for r in self.rows if r["system"] == "translog"]
        self.assertEqual(sorted(r["batch"] for r in tl), BATCHES)
        self.assertTrue(all(r["n"] == 1 for r in tl))

    def test_positive_and_p95_ge_p50(self):
        for r in self.rows:
            with self.subTest(r=r):
                self.assertGreater(r["p50"], 0)
                self.assertGreaterEqual(r["p95"], r["p50"])
                self.assertGreater(r["tps"], 0)

    def test_tps_from_p50(self):
        for r in self.rows:
            with self.subTest(r=r):
                self.assertTrue(tps_ok(r), r)

    def test_ingest_column(self):
        for r in self.rows:
            with self.subTest(r=r):
                self.assertFalse(math.isnan(r["ingest"]))
                self.assertGreater(r["ingest"], 0)
        raw = [ln.rsplit(",", 1)[1] for ln in self.lines[1:] if ln.startswith("translog,")]
        self.assertEqual(len(raw), 4)
        self.assertTrue(all(x != "nan" and float(x) > 0 for x in raw))

    def test_ledger_p50_grows_with_batch(self):
        for n in NS:
            p = [self.ledger[(n, b)]["p50"] for b in BATCHES]
            with self.subTest(n=n):
                self.assertEqual(p, sorted(p))
                self.assertEqual(len(set(p)), len(p))

    def test_ledger_p50_grows_with_n_at_1000(self):
        p = [self.ledger[(n, 1000)]["p50"] for n in NS]
        self.assertEqual(p, sorted(p))
        self.assertEqual(len(set(p)), len(p))

    def test_translog_faster_every_batch(self):
        for b in BATCHES:
            for n in NS:
                with self.subTest(n=n, batch=b):
                    self.assertGreater(self.trans[b]["tps"], self.ledger[(n, b)]["tps"])


class TestReadme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(README, encoding="utf-8") as f:
            cls.text = f.read()

    def test_mentions_rtt(self):
        self.assertRegex(self.text, r"2\s*[·x×*]\s*RTT")

    def test_mentions_nearest_rank(self):
        self.assertIn("nearest-rank", self.text.lower())

    def test_mentions_50_runs(self):
        self.assertRegex(self.text, r"\b50 runs\b")

    def test_timer_scope_stated(self):
        self.assertRegex(self.text.lower(), r"outside the timer")

    def bullet(self, prefix):
        found = [ln for ln in self.text.splitlines() if ln.startswith("- " + prefix)]
        self.assertEqual(len(found), 1, prefix)
        return found[0]

    def test_ledger_timer_names_every_timed_operation(self):
        b = self.bullet("Timed region, `ledger` rows")
        for op in ("`propose`", "`Validator::vote`", "`is_final`", "`append`",
                   "`LightClient::ingest`"):
            with self.subTest(op=op):
                self.assertIn(op, b)

    def test_translog_timer_names_every_timed_operation(self):
        b = self.bullet("Timed region, `translog` rows")
        for op in ("verify its signature once", "append", "`sth`", "`TransLogClient::ingest`",
                   "consistency proof", "inclusion path", "tx signature", "STH signature"):
            with self.subTest(op=op):
                self.assertIn(op, b)

    def test_translog_untimed_checks_are_stated_as_untimed(self):
        b = self.bullet("Timed region, `translog` rows")
        self.assertRegex(b, r"`prove`, `verify_sth` and the inclusion check are not timed")
        self.assertNotRegex(b, r"`ingest_p50_us` is `nan`")

    def test_translog_ingest_setup_is_b_to_2b(self):
        b = self.bullet("Timed region, `translog` rows")
        self.assertIn("head of size B", b)
        self.assertIn("2B head", b)
        self.assertIn("B -> 2B", b)
        out = self.bullet("Outside the timer")
        self.assertIn("log-client construction", out)
        self.assertIn("first head of size B", out)

    def test_signature_counts_cover_both_clients(self):
        b = self.bullet("Signature checks")
        self.assertIn("N+1 times", b)
        self.assertIn("one STH signature and one tx signature", b)
        self.assertIn("signs one head per batch", b)

    def test_no_stale_nan_wording(self):
        self.assertNotIn("no light client", self.text)


if __name__ == "__main__":
    unittest.main()
