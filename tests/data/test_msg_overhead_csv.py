#!/usr/bin/env python3
"""E3: checks for paper/data/msg_overhead.csv and msg_overhead.README.md (per-message and
handshake overhead, criterion medians via bench2csv).

Run: python -I tests/data/test_msg_overhead_csv.py -v

Timing caveat: the "grows with size" and tier-order checks compare medians measured at
different moments. On a loaded machine (other builds, the user's own work) a noisy run can
break them even though the code is fine; re-run the bench on a quiet machine before
treating such a failure as a code bug.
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
CSV_PATH = os.path.join(DATA, "msg_overhead.csv")
README = os.path.join(DATA, "msg_overhead.README.md")

HEADER = "bench,tier,size,median_ns,ci_low_ns,ci_high_ns"
SIZES = [256, 4096, 65536]
MSG_TIERS = ["plain", "lite", "full"]
MSG_BENCHES = MSG_TIERS + ["lite-fullwin", "full-fullwin"]
HS_TIERS = ["lite", "full"]
# Same order bench2csv writes.
BENCHES = (["msg/%s/%d" % (t, s) for t in MSG_BENCHES for s in SIZES]
           + ["handshake/%s" % t for t in HS_TIERS])
NUM = re.compile(r"^[0-9]+\.[0-9]$")  # bench2csv writes {:.1}


def parse(text):
    """Header line, lines, typed rows. Raises ValueError on any malformed field."""
    lines = text.splitlines()
    if not lines:
        raise ValueError("empty csv")
    rows = []
    for rec in csv.DictReader(io.StringIO(text)):
        if None in rec or any(v is None or v == "" for v in rec.values()):
            raise ValueError("bad field count: %r" % rec)
        vals = {}
        for k in ("median_ns", "ci_low_ns", "ci_high_ns"):
            if not NUM.match(rec[k]):
                raise ValueError("bad number %s=%r" % (k, rec[k]))
            vals[k] = float(rec[k])
            if not math.isfinite(vals[k]):
                raise ValueError("non-finite %s" % k)
        size = rec["size"]
        if size != "-" and not re.fullmatch(r"[1-9][0-9]*", size):
            raise ValueError("bad size %r" % size)
        rows.append({
            "bench": rec["bench"],
            "tier": rec["tier"],
            "size": size,
            "median": vals["median_ns"],
            "low": vals["ci_low_ns"],
            "high": vals["ci_high_ns"],
        })
    return lines[0], lines, rows


class TestParser(unittest.TestCase):
    """Edge cases of the checker itself: it must reject what the data tests rely on."""

    OK = "msg/plain/256,plain,256,1.0,0.5,2.0"

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            parse("")

    def test_header_only_has_no_rows(self):
        header, _, rows = parse(HEADER + "\n")
        self.assertEqual(header, HEADER)
        self.assertEqual(rows, [])

    def test_valid_row(self):
        _, _, rows = parse(HEADER + "\n" + self.OK + "\n")
        self.assertEqual(rows[0]["median"], 1.0)

    def test_missing_field_rejected(self):
        with self.assertRaises(ValueError):
            parse(HEADER + "\nmsg/plain/256,plain,256,1.0,0.5\n")

    def test_extra_field_rejected(self):
        with self.assertRaises(ValueError):
            parse(HEADER + "\n" + self.OK + ",9\n")

    def test_non_numeric_rejected(self):
        for bad in ("abc", "nan", "inf", "-1.0", "1", "1.25", "1e3", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(HEADER + "\nmsg/plain/256,plain,256,%s,0.5,2.0\n" % bad)

    def test_bad_size_rejected(self):
        for bad in ("0", "-1", "abc", "--", " 256", "0256"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(HEADER + "\nmsg/plain/x,plain,%s,1.0,0.5,2.0\n" % bad)

    def test_dash_size_accepted(self):
        _, _, rows = parse(HEADER + "\nhandshake/lite,lite,-,1.0,0.5,2.0\n")
        self.assertEqual(rows[0]["size"], "-")


class TestMsgOverheadCsv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CSV_PATH, encoding="utf-8", newline="") as f:
            cls.text = f.read()
        cls.header, cls.lines, cls.rows = parse(cls.text)
        cls.by = {r["bench"]: r for r in cls.rows}

    def test_exact_header(self):
        self.assertEqual(self.header, HEADER)

    def test_line_count_and_endings(self):
        self.assertEqual(len(self.lines), 18)
        self.assertEqual(len(self.rows), 17)
        self.assertTrue(self.text.endswith("\n"))
        self.assertFalse(self.text.endswith("\n\n"))
        self.assertNotIn("\r", self.text)

    def test_exact_bench_names_in_order(self):
        self.assertEqual([r["bench"] for r in self.rows], BENCHES)

    def test_tier_and_size_follow_bench_name(self):
        for r in self.rows:
            with self.subTest(bench=r["bench"]):
                parts = r["bench"].split("/")
                if parts[0] == "msg":
                    self.assertEqual(len(parts), 3)
                    self.assertEqual(r["tier"], parts[1].split("-")[0])
                    self.assertEqual(r["size"], parts[2])
                    self.assertIn(int(r["size"]), SIZES)
                else:
                    self.assertEqual(parts[0], "handshake")
                    self.assertEqual(len(parts), 2)
                    self.assertEqual(r["tier"], parts[1])

    def test_size_dash_exactly_for_handshakes(self):
        for r in self.rows:
            with self.subTest(bench=r["bench"]):
                is_hs = r["bench"].startswith("handshake/")
                self.assertEqual(r["size"] == "-", is_hs)
        raw = [ln.split(",")[2] for ln in self.lines[1:]]
        self.assertEqual(raw.count("-"), 2)

    def test_positive_and_ci_brackets_median(self):
        for r in self.rows:
            with self.subTest(bench=r["bench"]):
                self.assertGreater(r["low"], 0)
                self.assertLessEqual(r["low"], r["median"])
                self.assertLessEqual(r["median"], r["high"])

    def test_median_grows_with_size(self):
        # Can fail under load: medians at different sizes are measured at different times.
        for t in MSG_TIERS:
            m = [self.by["msg/%s/%d" % (t, s)]["median"] for s in SIZES]
            with self.subTest(tier=t):
                self.assertLess(m[0], m[1])
                self.assertLess(m[1], m[2])

    def test_each_tier_costs_at_least_the_one_below(self):
        # full does every lite step plus labels/ctx/scope/PEP on a larger message; lite does
        # plain-sized JSON work plus HMAC. Can fail under load (see module docstring).
        for s in SIZES:
            p, l, f = (self.by["msg/%s/%d" % (t, s)]["median"] for t in MSG_TIERS)
            with self.subTest(size=s):
                self.assertLess(p, l)
                self.assertLessEqual(l, f)

    def test_full_handshake_costs_more_than_lite(self):
        self.assertLess(self.by["handshake/lite"]["median"], self.by["handshake/full"]["median"])


class TestReadme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(README, encoding="utf-8") as f:
            cls.text = f.read()
        cls.low = cls.text.lower()

    def test_exists_and_non_empty(self):
        self.assertTrue(os.path.isfile(README))
        self.assertTrue(self.text.strip())

    def test_names_every_bench_family(self):
        for name in ("msg/plain/", "msg/lite/", "msg/full/", "handshake/lite", "handshake/full"):
            with self.subTest(name=name):
                self.assertIn(name, self.text)

    def test_names_timed_operations(self):
        for op in ("to_bytes", "parse", "seal", "open", "seal_with", "open_with_tmcp",
                   "check_scope", "server_pep"):
            with self.subTest(op=op):
                self.assertRegex(self.text, r"\b%s\b" % re.escape(op))

    def test_names_sizes(self):
        for s in SIZES:
            with self.subTest(size=s):
                self.assertRegex(self.text, r"\b%d\b" % s)

    def test_timer_scope_stated(self):
        self.assertIn("outside the timer", self.low)
        self.assertIn("key derivation", self.low)

    def test_replay_window_choice_stated(self):
        self.assertIn("replay window", self.low)
        self.assertRegex(self.text, r"\b1000\b")
        self.assertRegex(self.text, r"\b128\b")
        self.assertIn("fresh session", self.low)

    def test_states_statistic(self):
        self.assertIn("median", self.low)
        self.assertRegex(self.low, r"confidence interval")

    def test_determinism_stated(self):
        self.assertIn("deterministic", self.low)
        self.assertIn("black_box", self.text)


if __name__ == "__main__":
    unittest.main()
