"""W3a design-section tests (stdlib only).

Run: python -I tests/paper/test_design.py -v

Truth: docs/spec.md sections 1-7 and the ADRs (004-007, 012-014, 020) in
architecture-record-document.md. Constants are parsed from those files where
practical, so a spec change moves the allow-list with it.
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
DESIGN = SECTIONS_DIR / "design.tex"
SPEC = ROOT / "docs" / "spec.md"
ADR = ROOT / "architecture-record-document.md"
STE = ROOT / "scripts" / "ste_check.py"
BUILD_SCRIPT = ROOT / "scripts" / "build_paper.sh"
BUILD_LOG = PAPER / "build" / "main.log"
BUILD_AUX = PAPER / "build" / "main.aux"
BUILD_PDF = PAPER / "build" / "main.pdf"
BUILD_TIMEOUT = 600

CARRY = r"\b(?:holds?|carr(?:y|ies)|adds?|includes?|contains?|sends?)\b"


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


def design_tex():
    return strip_comments(DESIGN.read_text(encoding="utf-8"))


def prose(tex):
    """Body text without figure floats, headings and commands (keeps \\texttt contents)."""
    t = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", " ", tex, flags=re.S)
    t = re.sub(r"\\(?:sub)*section\*?\{[^}]*\}", " ", t)
    t = re.sub(r"\\label\{[^}]*\}", " ", t)
    t = re.sub(r"~?\\ref\{[^}]*\}", " REF", t)
    t = re.sub(r"\\(?:texttt|emph|textbf|textit)\{([^}]*)\}", r"\1", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def sentences(tex):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", prose(tex)) if s.strip()]


def find_sentence(sents, *patterns):
    hits = [s for s in sents if all(re.search(p, s) for p in patterns)]
    return hits


def list_items(fragment):
    """'a, b, c and d' -> ['a', 'b', 'c', 'd'] (Oxford comma tolerated)."""
    fragment = fragment.rstrip(". ")
    parts = re.split(r",\s*(?:and\s+)?|\s+and\s+", fragment)
    return [p.strip() for p in parts if p.strip()]


def spec_text():
    return SPEC.read_text(encoding="utf-8")


def spec_section(n):
    m = re.search(rf"^## {n} .*?(?=^## \d+ |\Z)", spec_text(), flags=re.S | re.M)
    if not m:
        raise AssertionError(f"spec.md has no section {n}")
    return m.group(0)


def brace_fields(s):
    """'{a, b:[..], c: x|y}' -> {'a','b','c'} (top-level keys only)."""
    s = re.sub(r"\[[^\]]*\]", "", s)
    return {m.group(1) for m in re.finditer(r"(?:^|[{,])\s*`?([A-Za-z_]\w*)`?(?=\s*[:,}\[]|\s*$)", s)}


def spec_tmcp_object_fields():
    sec4 = spec_section(4)
    block = re.search(r"```(.*?)```", sec4, flags=re.S).group(1)
    obj = block[block.index('"tmcp":'):]
    obj = re.sub(r"//[^\n]*", "", obj)
    obj = re.sub(r"\[\{[^\]]*\]", "[]", obj)  # drop nested label keys o, l
    return set(re.findall(r'"(\w+)"\s*:', obj)) - {"tmcp"}


def spec_message_fields(name):
    sec5 = spec_section(5)
    m = re.search(rf"`?{name}\s*\{{([^}}]*)\}}", sec5)
    if not m:
        raise AssertionError(f"spec.md section 5 has no message {name}")
    fields = brace_fields("{" + m.group(1) + "}")
    return fields


def spec_full_additions():
    sec5 = spec_section(5)
    out = set()
    for m in re.finditer(r"adds `?\{?([^`}.]*)\}?`?", sec5):
        out |= brace_fields("{" + m.group(1) + "}")
    return out


def spec_security_context_fields():
    m = re.search(r"SecurityContext = `\{([^`]*)\}`", spec_section(5))
    return brace_fields("{" + m.group(1) + "}")


def spec_record_fields(name):
    m = re.search(rf"- {name}[^:]*: `\{{([^`]*)\}}`", spec_section(3))
    return brace_fields("{" + m.group(1) + "}")


def adr_text():
    return ADR.read_text(encoding="utf-8")


def adr(n):
    m = re.search(rf"^## ADR-{n:03d}:.*?(?=^## ADR-|\Z)", adr_text(), flags=re.S | re.M)
    if not m:
        raise AssertionError(f"ADR-{n:03d} missing")
    return m.group(0)


def figure_envs(tex):
    return re.findall(r"\\begin\{(figure\*?)\}(.*?)\\end\{\1\}", tex, flags=re.S)


def run_build():
    bash = find_bash()
    if bash is None:
        raise unittest.SkipTest("bash not found")
    return subprocess.run(
        [bash, str(BUILD_SCRIPT)],
        cwd=str(ROOT), capture_output=True, text=True, errors="replace", timeout=BUILD_TIMEOUT,
    )


# ---------------------------------------------------------------- AC 1: constants
class TestConstants(unittest.TestCase):
    """AC1: every number and constant in the text matches the spec."""

    @classmethod
    def setUpClass(cls):
        cls.tex = design_tex()
        cls.prose = prose(cls.tex)
        spec = spec_text()
        sec2, sec4 = spec_section(2), spec_section(4)
        cls.window_s = int(re.search(r"\|now\s*[−-]\s*ts\|\s*>\s*(\d+)\s*s", sec4).group(1))
        cls.nonces = int(re.search(r"\((\d+) nonces\)", sec4).group(1))
        cls.id_bytes = int(re.search(r"H\(pk\)\[0\.\.(\d+)\]", sec2).group(1))
        cls.id_hex = int(re.search(r"(\d+)-char identity code", sec2).group(1))
        cls.hkdf_info = set(re.findall(r'info="([^"]+)"(?:/"([^"]+)")?', spec_section(5))[0])
        cls.type_tags = set(re.findall(r'"(tmcp1/[a-z]+)"', adr(20))) | set(
            re.findall(r"tmcp1/[a-z]+", spec)
        )
        nm = re.search(r"N = (3f\+1)", spec)
        cls.n_formula = nm.group(1) if nm else None
        cls.allowed_numbers = {cls.window_s, cls.nonces, cls.id_bytes, cls.id_hex}

    def test_spec_parse_sanity(self):
        # Guards the parsers: values the ADRs fix (ADR-012, ADR-007).
        self.assertEqual(self.window_s, 30)
        self.assertEqual(self.nonces, 1000)
        self.assertEqual(self.id_bytes, 16)
        self.assertEqual(self.id_hex, 2 * self.id_bytes)
        self.assertIn("30 s", adr(12))
        self.assertIn("1000 nonces", adr(12))
        self.assertIn("H(pk)[0..16]", adr(7))
        self.assertEqual(self.hkdf_info, {"tmcp1 c2s", "tmcp1 s2c"})
        self.assertIn("tmcp1/tool", self.type_tags)

    def test_replay_window_seconds(self):
        m = re.findall(r"(\d+)\s*(?:seconds|s\b|~s\b)", self.prose)
        self.assertTrue(m, "replay time window not stated")
        for v in m:
            self.assertEqual(int(v), self.window_s, f"time window {v} s, spec says {self.window_s} s")
        self.assertRegex(self.prose, rf"timestamp[^.]*more than {self.window_s} seconds")

    def test_nonce_window(self):
        m = re.findall(r"(\d+)\s+(?:live\s+)?nonces", self.prose)
        self.assertEqual([int(x) for x in m], [self.nonces])
        self.assertRegex(self.prose, rf"window holds at most {self.nonces} live nonces, and the receiver rejects a new nonce when the window is full")

    def test_identity_code_length(self):
        s = find_sentence(sentences(self.tex), r"identity code", r"SHA-256")
        self.assertEqual(len(s), 1, s)
        self.assertRegex(s[0], rf"first {self.id_bytes} bytes of the SHA-256 hash of a public key")
        # Boundary: neither the full hash nor a hex-length confusion (e.g. "32 bytes").
        self.assertNotRegex(self.prose, r"\b(?:32|64)\s+bytes")

    def test_algorithms_match_spec(self):
        sec2 = spec_section(2)
        for alg in ("Ed25519", "HMAC-SHA256", "HKDF-SHA256", "X25519", "SHA-256"):
            self.assertIn(alg, sec2, f"spec lacks {alg}")
            self.assertIn(alg, self.prose, f"text lacks {alg}")
        # Rejection: no algorithm that the spec does not use.
        for bad in ("ECDSA", "RSA", "P-256", "SHA-1", "SHA-512", "BLAKE", "AES", "ChaCha", "Poly1305"):
            self.assertNotIn(bad, self.prose, f"algorithm {bad} is not in the spec")

    def test_type_tags_are_spec_tags(self):
        tags = re.findall(r"tmcp1/[A-Za-z]+", self.tex)
        self.assertTrue(tags, "no type tag example")
        for t in tags:
            self.assertIn(t, self.type_tags, f"type tag {t} not in spec/ADR-020")

    def test_hkdf_info_strings_if_mentioned(self):
        for m in re.findall(r"tmcp1\s+[a-z0-9]+", self.prose):
            self.assertIn(m, self.hkdf_info, f"HKDF info {m!r} not in spec")

    def test_validator_count_if_mentioned(self):
        for m in re.findall(r"N\s*=\s*\$?([^$\s.,]+)", self.tex):
            self.assertEqual(m.replace(" ", ""), self.n_formula)

    def test_no_numbers_outside_allow_list(self):
        t = self.prose
        for token in ("Ed25519", "X25519", "HMAC-SHA256", "HKDF-SHA256", "SHA-256", "tmcp1"):
            t = t.replace(token, " ")
        nums = {int(x) for x in re.findall(r"(?<![\w/])\d+(?![\w/])", t)}
        extra = nums - self.allowed_numbers
        self.assertFalse(extra, f"numbers not in the spec allow-list {sorted(self.allowed_numbers)}: {sorted(extra)}")

    def test_number_words_match_spec(self):
        modes_line = re.search(r"Modes \(client\):([^\n]*)", spec_section(5)).group(1)
        spec_modes = re.findall(r"(\w+) \(", modes_line)
        self.assertEqual(spec_modes, ["permissive", "prompt", "strict"])
        m = re.search(r"one of (\w+) modes: ([^.]*)\.", self.prose)
        self.assertIsNotNone(m, "client modes not stated")
        words = {"two": 2, "three": 3, "four": 4}
        self.assertEqual(words.get(m.group(1)), len(spec_modes))
        self.assertEqual([x.replace("or ", "").strip() for x in re.split(r",\s*|\s+or\s+", m.group(2))], spec_modes)
        if re.search(r"\b[Tt]wo policy enforcement points\b", self.prose):
            self.assertIn("Two PEPs share one PDP", spec_section(6))


# ---------------------------------------------------------------- AC 2: message fields
class TestMessageFields(unittest.TestCase):
    """AC2: no invented fields; every tmcp object field is mentioned."""

    TMCP_CONCEPTS = {
        "v": r"\bversion\b",
        "tier": r"\btier\b",
        "sid": r"\bsession identifier\b",
        "dir": r"\bdirection\b",
        "ts": r"\btimestamp\b",
        "nonce": r"\bnonce\b",
        "origin": r"\borigin\b",
        "ctx": r"\bcontext\b",
        "labels": r"\blabels?\b",
        "mac": r"\bMAC\b",
    }

    @classmethod
    def setUpClass(cls):
        cls.tex = design_tex()
        cls.sents = sentences(cls.tex)
        cls.tmcp = spec_tmcp_object_fields()
        cls.hello = spec_message_fields("tmcp_hello")
        cls.server = spec_message_fields("tmcp_server")
        cls.finish = spec_message_fields("tmcp_finish")
        cls.full_add = spec_full_additions()
        cls.ctx = spec_security_context_fields()
        cls.tool = spec_record_fields("ToolRecord")

    def map_items(self, items, table, allowed, what):
        out = []
        for it in items:
            hit = [f for pat, f in table if re.search(pat, it)]
            self.assertTrue(hit, f"{what}: {it!r} maps to no spec field (invented?)")
            self.assertIn(hit[0], allowed, f"{what}: {it!r} -> {hit[0]} not in spec {sorted(allowed)}")
            out.append(hit[0])
        return out

    def test_spec_parse_sanity(self):
        self.assertEqual(
            self.tmcp, {"v", "tier", "sid", "dir", "ts", "nonce", "origin", "ctx", "labels", "mac"}
        )
        self.assertEqual(self.hello, {"v", "tiers_offered", "nc", "epk_c"})
        self.assertEqual(self.server, {"cert", "tool_records", "tier", "ns", "epk_s", "sig_s"})
        self.assertEqual(self.finish, {"ctx", "sig_c"})
        self.assertTrue({"agent_cert", "user_cert", "delegation", "server_identity"} <= self.full_add)
        self.assertEqual(self.ctx, {"sid", "user_id", "agent_id", "delegation", "risk"})

    def test_tmcp_object_sentence_has_only_spec_fields(self):
        s = find_sentence(self.sents, r"^The object holds")
        self.assertEqual(len(s), 1, "no 'The object holds ...' sentence")
        items = list_items(re.sub(r"^The object holds\s+", "", s[0]))
        table = [(p, f) for f, p in self.TMCP_CONCEPTS.items()]
        self.map_items(items, table, self.tmcp, "tmcp object")

    def test_every_tmcp_field_is_mentioned_as_carried(self):
        missing = []
        for field in sorted(self.tmcp):
            pat = self.TMCP_CONCEPTS[field]
            if not find_sentence(self.sents, pat, CARRY):
                missing.append(field)
        self.assertFalse(
            missing,
            f"tmcp object fields of spec.md section 4 never described as carried by a message: {missing}",
        )

    def test_tmcp_hello_fields(self):
        s = find_sentence(self.sents, r"client sends", r"offer")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?client sends\s+", "", s[0]))
        got = self.map_items(
            items,
            [(r"tiers?.*offer", "tiers_offered"), (r"\bnonce\b", "nc"), (r"ephemeral key", "epk_c"), (r"version", "v")],
            self.hello,
            "tmcp_hello",
        )
        self.assertEqual(len(got), len(set(got)), f"duplicate hello field {got}")

    def test_tmcp_server_fields(self):
        s = find_sentence(self.sents, r"server answers with")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?answers with\s+", "", s[0]))
        self.map_items(
            items,
            [
                (r"capability certificate", "cert"),
                (r"tool records?", "tool_records"),
                (r"chosen tier", "tier"),
                (r"\bnonce\b", "ns"),
                (r"ephemeral key", "epk_s"),
            ],
            self.server,
            "tmcp_server",
        )
        sig = find_sentence(self.sents, r"server signs", r"transcript")
        self.assertEqual(len(sig), 1, "sig_s over the transcript hash not described")
        self.assertIn("sig_s", self.server)

    def test_tmcp_finish_fields(self):
        s = find_sentence(self.sents, r"final message with")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?final message with\s+", "", s[0]))
        got = self.map_items(
            items, [(r"security context", "ctx"), (r"signature of the agent", "sig_c")], self.finish, "tmcp_finish"
        )
        self.assertEqual(set(got), self.finish)

    def test_full_hello_and_server_additions(self):
        s = find_sentence(self.sents, r"FULL tier adds identity certificates for")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?identity certificates for\s+", "", s[0]))
        self.map_items(
            items,
            [(r"\buser\b", "user_cert"), (r"\bagent\b", "agent_cert"), (r"\bserver\b", "server_identity")],
            self.full_add,
            "FULL hello/server",
        )
        self.assertTrue(find_sentence(self.sents, r"delegation token", r"user", r"agent"))
        self.assertIn("delegation", self.full_add)

    def test_security_context_fields_both_ways(self):
        s = find_sentence(self.sents, r"security context holds")
        self.assertEqual(len(s), 1, s)
        items = list_items(re.sub(r"^.*?security context holds\s+", "", s[0]))
        got = self.map_items(
            items,
            [
                (r"\bsession\b", "sid"),
                (r"\buser\b", "user_id"),
                (r"\bagent\b", "agent_id"),
                (r"delegation", "delegation"),
                (r"\brisk\b", "risk"),
            ],
            self.ctx,
            "SecurityContext",
        )
        self.assertEqual(set(got), self.ctx, "security context fields incomplete")

    def test_tool_record_fields(self):
        mapped = {
            r"tool record binds a tool name": "name",
            r"tool name and version": "version",
            r"hash of its definition": "def_hash",
            r"output level": "output_level",
            r"risk of the tool": "risk",
        }
        text = " ".join(self.sents)
        for pat, field in mapped.items():
            if re.search(pat, text):
                self.assertIn(field, self.tool, f"{pat!r} -> {field} not a ToolRecord field")

    def test_taint_label_fields(self):
        s = find_sentence(self.sents, r"taint label holds")
        self.assertEqual(len(s), 1, s)
        self.assertRegex(s[0], r"origin and a level")
        self.assertIn("label = {origin, level}", adr(14))
        self.assertRegex(s[0] + " ".join(self.sents), r"level comes from the signed tool record")

    def test_no_texttt_identifier_outside_spec(self):
        spec = spec_text() + adr_text()
        for ident in re.findall(r"\\texttt\{([^}]*)\}", self.tex):
            self.assertIn(ident, spec, f"\\texttt{{{ident}}} is not a spec identifier")


# ---------------------------------------------------------------- AC 3: figures
class TestFigures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = design_tex()
        cls.figs = figure_envs(cls.tex)
        cls.outside = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", " ", cls.tex, flags=re.S)

    def fig(self, label):
        hits = [body for env, body in self.figs if f"\\label{{{label}}}" in body]
        self.assertEqual(len(hits), 1, f"expected one float with \\label{{{label}}}")
        env = [env for env, body in self.figs if f"\\label{{{label}}}" in body][0]
        self.assertEqual(env, "figure*", f"{label} must be a figure* float")
        return hits[0]

    def check(self, label, pdf):
        body = self.fig(label)
        inc = re.findall(r"\\includegraphics(?:\[([^\]]*)\])?\{([^}]*)\}", body)
        self.assertEqual(len(inc), 1, inc)
        opts, path = inc[0]
        self.assertEqual(path.replace("\\", "/").removesuffix(".pdf") + ".pdf", f"figures/{pdf}")
        self.assertTrue((PAPER / "figures" / pdf).is_file(), f"paper/figures/{pdf} missing")
        w = re.search(r"width\s*=\s*([0-9.]*)\s*\\(textwidth|linewidth|columnwidth)", opts)
        self.assertIsNotNone(w, f"{label}: width must be given relative to \\textwidth, got [{opts}]")
        factor = float(w.group(1)) if w.group(1) else 1.0
        self.assertGreater(factor, 0.0)
        self.assertLessEqual(factor, 1.0, f"{label}: width {factor}\\textwidth > \\textwidth")
        self.assertNotRegex(opts, r"\b(?:cm|mm|in|pt)\b", "absolute width")
        # The label must follow the caption, or \ref gets the section number.
        self.assertRegex(body, re.compile(r"\\caption\{.*?\}.*?\\label\{" + re.escape(label) + r"\}", re.S))
        self.assertRegex(self.outside, r"\\ref\{" + re.escape(label) + r"\}", f"{label} not referenced in text")

    def test_arch_figure_dropped_for_the_page_budget(self):
        # was test_arch_figure. Fig. 1 (arch.pdf) is dropped to fit the 8-page body (user
        # decision 2026-12-05); the Overview text and the ledger section carry its content.
        self.assertEqual([b for e, b in self.figs if "fig:arch" in b], [])
        self.assertNotIn("fig:arch", self.tex)
        self.assertNotIn("arch.pdf", self.tex)

    def test_handshake_figure(self):
        self.check("fig:handshake", "handshake.pdf")

    def test_system_figure(self):
        # ADR-050: paper-writing guide. The system figure moves from the appendix into the body.
        self.check("fig:system", "system.pdf")

    def test_exactly_two_floats_system_then_handshake(self):
        # was exactly one float (page budget). ADR-049: venue dropped, and ADR-050:
        # paper-writing guide moves the system figure into the Overview: two floats, in order.
        self.assertEqual(len(self.figs), 2)
        labels = [re.search(r"\\label\{([^}]*)\}", body).group(1) for _, body in self.figs]
        self.assertEqual(labels, ["fig:system", "fig:handshake"])


# ---------------------------------------------------------------- AC 4: STE, labels, build
class TestSte(unittest.TestCase):
    def test_ste_check_exits_zero(self):
        r = subprocess.run(
            [sys.executable, "-I", str(STE), str(DESIGN)], capture_output=True, text=True, errors="replace"
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestLabelsAndRefs(unittest.TestCase):
    def test_keeps_section_label_once(self):
        tex = design_tex()
        self.assertEqual(tex.count("\\label{sec:design}"), 1)
        self.assertRegex(tex, r"\\section\{[^}]*\}\s*\\label\{sec:design\}")

    def test_refers_to_ledger_section(self):
        self.assertRegex(design_tex(), r"\\ref\{sec:ledger\}")

    def test_every_ref_resolves_statically(self):
        labels = set()
        for p in SECTIONS_DIR.glob("*.tex"):
            labels |= set(re.findall(r"\\label\{([^}]*)\}", strip_comments(p.read_text(encoding="utf-8"))))
        for ref in re.findall(r"\\(?:auto|c|C|eq)?ref\{([^}]*)\}", design_tex()):
            self.assertIn(ref, labels, f"\\ref{{{ref}}} has no \\label")

    def test_every_cite_is_in_bib(self):
        bib = (PAPER / "refs.bib").read_text(encoding="utf-8")
        keys = set(re.findall(r"@\w+\s*\{\s*([^,\s]+)\s*,", bib))
        for grp in re.findall(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}", design_tex()):
            for k in grp.split(","):
                self.assertIn(k.strip(), keys)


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

    def test_design_labels_in_aux(self):
        aux = BUILD_AUX.read_text(encoding="utf-8", errors="replace")
        for lab in ("sec:design", "fig:handshake", "sec:ledger"):  # was also fig:arch (dropped)
            self.assertIn(f"\\newlabel{{{lab}}}", aux)

    def test_figures_float_numbers_distinct(self):
        # was: fig:arch and fig:handshake distinct; now the one figure must not resolve to the
        # section number (the label must follow the caption).
        aux = BUILD_AUX.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"\\newlabel\{fig:handshake\}\{\{([^}]*)\}", aux)
        self.assertIsNotNone(m, "fig:handshake")
        sec = re.search(r"\\newlabel\{sec:design\}\{\{([^}]*)\}", aux)
        self.assertIsNotNone(sec)
        self.assertNotEqual(m.group(1), sec.group(1), "fig label resolves to the section number")


# ---------------------------------------------------------------- AC 5: terminology
class TestTerms(unittest.TestCase):
    REQUIRED = ["capability certificate", "tool record", "security context", "PDP", "PEP", "LITE", "FULL"]
    SYNONYMS = {
        "capability certificate": [r"\bcapability cert\b(?!ificate)", r"\bcap(?:ability)?[- ]cert\b(?!ificate)",
                                   r"\bserver certificate\b", r"\bcapability credential\b"],
        "tool record": [r"\btool (?:manifest|descriptor|attestation|entry)\b"],
        "security context": [r"\bsecurity ctx\b", r"\bsession context\b", r"\bcontext object\b"],
        "PDP": [r"\bpolicy engine\b", r"\bdecision engine\b"],
        "PEP": [r"\benforcement point\b(?!s \(PEP\))", r"\bpolicy guard\b"],
        "LITE": [r"\bLite\b", r"\blite tier\b", r"\blite mode\b"],
        "FULL": [r"\bFull tier\b", r"\bfull tier\b", r"\bfull mode\b"],
    }
    DEFS = {"PDP": "policy decision point", "PEP": "policy enforcement point"}

    @classmethod
    def setUpClass(cls):
        cls.text = prose(design_tex())
        cls.spec = spec_text() + adr(13) + adr(14)

    def test_required_terms_present_exactly(self):
        for term in self.REQUIRED:
            self.assertRegex(self.text, r"\b" + re.escape(term) + r"s?\b", f"term {term!r} missing")

    def test_terms_exist_in_spec(self):
        spec_words = {
            "capability certificate": r"CapabilityCert",
            "tool record": r"ToolRecord|tool record",
            "security context": r"SecurityContext",
            "PDP": r"\bPDP\b",
            "PEP": r"\bPEPs?\b",
            "LITE": r"\bLITE\b",
            "FULL": r"\bFULL\b",
        }
        for term, pat in spec_words.items():
            self.assertRegex(self.spec, pat, f"spec has no {term}")

    def test_no_undefined_synonyms(self):
        for term, pats in self.SYNONYMS.items():
            for p in pats:
                m = re.search(p, self.text)
                self.assertIsNone(m, f"synonym {m.group(0) if m else ''!r} used for {term!r}")

    def test_acronyms_defined_at_first_use(self):
        for acr, long in self.DEFS.items():
            first = re.search(r"\b" + acr + r"s?\b", self.text)
            self.assertIsNotNone(first, acr)
            d = re.search(long + r"s?\s*\(" + acr + r"s?\)", self.text, flags=re.I)
            self.assertIsNotNone(d, f"{acr} is never defined as '{long} ({acr})'")
            self.assertLessEqual(d.end(), first.end() + 1, f"{acr} used before its definition")

    def test_tier_names_uppercase(self):
        for m in re.finditer(r"\b(lite|full|Lite|Full)\s+tier", self.text):
            self.fail(f"tier name must be LITE/FULL: {m.group(0)!r}")


# ---------------------------------------------------------------- P5: facts after the fix wave
CRATES = ROOT / "crates"
LITE_SESSION_RS = CRATES / "tmcp-proto" / "src" / "lite" / "session.rs"
FULL_HANDSHAKE_RS = CRATES / "tmcp-proto" / "src" / "full" / "handshake.rs"
LITE_CLIENT_RS = CRATES / "tmcp-proto" / "src" / "lite" / "client.rs"

# Phrases that were true before the fix wave and are false now (spec.md §2, §3, §5, §6).
STALE_DESIGN = {
    "replay window per peer (spec §2: one per session, not per peer)": r"nonces of the peer",
    "pin only at first approval (spec §3: a matching record is the first pin)": r"at first approval",
    "scope wildcard (spec §6: * is an ordinary name)": r"(?i)\bwildcard\b|\* (?:grants|matches) (?:all|every)",
    "revocation ends a session (spec §5: it does not)": r"(?i)revocation (?:ends|closes|terminates) (?:a|the) (?:live )?session",
    "JCS canonical form (spec §2: canon is not JCS)": r"(?i)\bRFC\s*8785\b|\bJCS\b",
}


def stale_hits(text, table=STALE_DESIGN):
    return [name for name, pat in table.items() if re.search(pat, text)]


def fn_body(src, name):
    """Body of `fn name` up to the next top-level `fn` or `impl` (enough for order checks)."""
    m = re.search(r"\bfn " + re.escape(name) + r"\b.*?(?=\n    (?:pub(?:\([a-z]+\))? )?fn |\nimpl |\Z)", src, re.S)
    if not m:
        raise AssertionError(f"fn {name} not found")
    return m.group(0)


class TestP5Facts(unittest.TestCase):
    """P5 AC1: each new design.tex fact is in spec.md and, where cheap, in the Rust code."""

    @classmethod
    def setUpClass(cls):
        cls.tex = design_tex()
        cls.text = prose(cls.tex)
        cls.sents = sentences(cls.tex)
        cls.spec = spec_text()

    def one(self, *pats):
        hits = find_sentence(self.sents, *pats)
        self.assertEqual(len(hits), 1, f"want exactly one sentence matching {pats}: {hits}")
        return hits[0]

    # -- stale phrases (rejection path)
    def test_no_stale_phrase(self):
        self.assertEqual(stale_hits(self.text), [])

    def test_stale_detector_catches_each_old_phrase(self):
        old = [
            "It rejects a nonce that is in the window of the last 1000 nonces of the peer.",
            "The client also stores the definition hash of each tool at first approval.",
            "The scope entry * is a wildcard.",
            "A revocation ends the live session.",
            "Canonical JSON follows JCS.",
        ]
        for line in old:
            with self.subTest(line=line):
                self.assertTrue(stale_hits(line), line)
        self.assertEqual(stale_hits(""), [])

    # -- encodings
    def test_keys_sorted_by_code_point_order(self):
        self.assertIn("code point order", spec_section(2))
        self.one(r"TMCP sorts keys by code point order")
        self.assertNotRegex(self.text, r"(?i)UTF-16")

    def test_hkdf_context_is_direction_label_and_transcript_hash_in_both_tiers(self):
        sec5 = spec_section(5)
        self.assertRegex(sec5, r"Session keys, in both tiers:.*info=\"tmcp1 c2s\"/\"tmcp1 s2c\" followed by the 32 bytes of h")
        s = self.one(r"HKDF", r"direction label")
        self.assertRegex(s, r"transcript hash")
        self.assertRegex(s, r"in both tiers")
        src = (CRATES / "tmcp-proto" / "src" / "lite" / "handshake.rs").read_text(encoding="utf-8")
        self.assertIn("let info = [dir, h.as_slice()].concat();", src)

    # -- replay window and session lifetime
    def test_nonce_window_is_per_session(self):
        self.assertIn("one per session, not per peer", spec_section(2))
        self.assertNotRegex(self.text, r"(?i)nonces? of the peer|per peer")

    def test_lite_session_ends_at_cap_cert_expiry(self):
        self.assertIn("LITE: `cert.expires_at`", self.spec)
        self.one(r"session ends at the expiry of the capability certificate")

    def test_expiry_checked_first_and_uses_no_nonce(self):
        self.assertRegex(self.spec, r"`seal` and `open` both refuse when `now >= not_after` \(`SessionExpired`\)\. This is the first check, so it burns no nonce")
        s = self.one(r"check this first")
        self.assertRegex(s, r"sender and the receiver")
        self.assertRegex(s, r"does not enter the nonce window")
        src = LITE_SESSION_RS.read_text(encoding="utf-8")
        body = fn_body(src, "open_ext")
        first = re.search(r"\{\s*(self\.\w+\(now\)\?)", body[body.index(") -> Result"):])
        self.assertIsNotNone(first)
        self.assertEqual(first.group(1), "self.check_alive(now)?", "open_ext must check expiry first")
        # The sender: seal_inner checks expiry before it draws the nonce.
        body = fn_body(src, "seal_inner")
        self.assertRegex(body, r"\)\s*->\s*Result<[^{]*\{\s*self\.check_alive\(now\)\?")
        self.assertLess(body.index("check_alive"), body.index("let mut nonce"))

    def test_revocation_does_not_end_live_session(self):
        self.assertIn("A revoke does not end a live session", self.spec)
        self.one(r"revocation does not end a live session")

    def test_full_session_end_lists_exactly_the_spec_inputs(self):
        self.assertRegex(self.spec, r"FULL: the earliest of `cert\.expires_at`, the `server_identity`, the agent cert and the user cert `expires_at`, and the `exp` of the token")
        s = self.one(r"FULL session ends at the earliest expiry of")
        frag = s.split("expiry of", 1)[1]
        got = [re.sub(r"^the ", "", x) for x in list_items(frag)]
        self.assertEqual(got, ["capability certificate", "server identity", "agent certificate",
                               "user certificate", "delegation token"])
        body = fn_body(FULL_HANDSHAKE_RS.read_text(encoding="utf-8"), "session_end")
        for field in ("server_identity.expires_at", "fh.agent_cert.expires_at",
                      "fh.user_cert.expires_at", "t.exp", "u64::min"):
            self.assertIn(field, body)

    def test_full_session_end_list_boundary(self):
        # Boundary: a list with one input fewer or one more is caught by the exact comparison.
        want = ["capability certificate", "server identity", "agent certificate",
                "user certificate", "delegation token"]
        self.assertNotEqual(list_items("the capability certificate, the server identity and the agent certificate"), want)
        self.assertNotEqual(want + ["tool record"], want)

    # -- context before nonce
    def test_ctx_checked_before_nonce(self):
        self.assertIn("A message with a wrong `ctx` burns no nonce", self.spec)
        s = self.one(r"context hash before it records the nonce")
        self.assertRegex(s, r"wrong context uses no nonce")
        body = fn_body(LITE_SESSION_RS.read_text(encoding="utf-8"), "open_ext")
        self.assertLess(body.index("LiteError::BadCtx"), body.index('field("nonce")'))

    # -- scope
    def test_scope_match_is_exact_and_star_is_ordinary(self):
        sec6 = spec_section(6)
        self.assertIn('`"*"` is an ordinary name and grants only a tool named `*`', sec6)
        self.one(r"only if the tool name is in the scope of the token")
        s = self.one(r"match is exact")
        self.assertRegex(s, r"\* is an ordinary name")

    # -- FULL finish signature and transcript extension
    def test_agent_signature_covers_transcript_hash_and_ctx_hash(self):
        self.assertIn("sig_c` = Sign(sk_agent, typed_bytes({\"h\": hex(H(h ‖ H(canon(ctx))))}, tmcp1/fin))", self.spec)
        s = self.one(r"This signature covers")
        self.assertRegex(s, r"transcript hash")
        self.assertRegex(s, r"hash of the security context")
        body = fn_body(FULL_HANDSHAKE_RS.read_text(encoding="utf-8"), "fin_input")
        self.assertIn("m.extend_from_slice(&ctx.hash());", body)
        self.assertIn("TAG_FIN", body)

    def test_transcript_covers_exactly_the_ext_members(self):
        m = re.search(r"`ext = hex\(H\(canon\(\{([^}]*)\}\)\)\)`", self.spec)
        self.assertIsNotNone(m, "spec ext definition moved")
        spec_items = [x.strip().replace("_", " ") for x in m.group(1).split(",")]
        self.assertEqual(spec_items, ["agent cert", "user cert", "delegation", "server identity"])
        s = self.one(r"transcript hash also covers")
        got = [re.sub(r"^the ", "", x) for x in list_items(s.split("covers", 1)[1])]
        self.assertEqual(got, ["agent certificate", "user certificate", "delegation", "server identity"])

    def test_relay_sentence_follows_ext_sentence(self):
        i = next(k for k, x in enumerate(self.sents) if "transcript hash also covers" in x)
        self.assertRegex(self.sents[i + 1], r"if a second agent forwards the hello of an honest agent with its own certificates, the honest client rejects the server signature")
        self.assertIn("sig_s` then fails at the honest client", self.spec)

    # -- records and pins
    def test_record_must_match_in_every_mode_and_sets_first_pin(self):
        self.assertIn("A difference is `RecordMismatch` in every mode", self.spec)
        self.assertIn("A record that matches is itself the first pin, in every mode", self.spec)
        s = self.one(r"must match the record of the same name")
        self.assertRegex(s, r"in every mode")
        self.assertRegex(s, r"first pin")
        body = fn_body(LITE_CLIENT_RS.read_text(encoding="utf-8"), "check_tool")
        # RecordMismatch is decided before any mode or pin lookup.
        self.assertLess(body.index("RecordMismatch"), body.index("self.mode"))
        self.assertLess(body.index("RecordMismatch"), body.index("self.tool_pins.get"))

    def test_no_record_rejected_in_strict(self):
        self.assertIn("Strict rejects (`NoRecord`)", self.spec)
        self.one(r"client rejects a tool with no record in strict mode")

    def test_pin_change_per_mode_in_spec_order(self):
        self.assertRegex(self.spec, r"Permissive warns and keeps the pin\. Prompt asks and replaces the pin on approval\. Strict rejects \(`DefHashChanged`\)")
        s = self.one(r"differs from the pin")
        self.assertRegex(s, r"permissive mode warns, prompt mode asks and strict mode rejects")

    def test_strict_update_path_and_unwired_callback(self):
        sec3 = spec_section(3)
        self.assertIn("The legitimate update path in Strict is registration on the anchor", sec3)
        self.assertIn("the crates do not do this", sec3)
        self.one(r"In strict mode, the update path is a registration on the anchor")
        self.one(r"rollback rule")
        self.one(r"callback of the host")
        self.one(r"crates do not connect this callback to the pin store")
        # No crate passes LiteClient::pin_tool as the ledger/translog callback.
        for p in CRATES.rglob("*.rs"):
            if "tests" in p.parts or p.name == "client.rs":
                continue
            src = p.read_text(encoding="utf-8")
            with self.subTest(file=str(p.relative_to(ROOT))):
                self.assertNotRegex(src, r"\.ingest\([^;]*pin_tool", "a crate wires the pin callback")

    def test_two_named_pins(self):
        self.one(r"tier pin stops a downgrade, and a tool pin stops a rug pull")
        self.assertNotRegex(self.text, r"\bTwo pins stop\b")


# ---------------------------------------------------------------- R1: review fix round (D3)
REPLAY_RS = CRATES / "tmcp-core" / "src" / "replay.rs"
CANON_RS = CRATES / "tmcp-core" / "src" / "canon.rs"
CRYPTO_RS = CRATES / "tmcp-core" / "src" / "crypto.rs"
FULL_DIR = CRATES / "tmcp-proto" / "src" / "full"
BIB = PAPER / "refs.bib"
PROOFS = ROOT / "proofs"

# Each primitive is cited with its defining RFC, right after its name.
PRIMITIVE_RFC = {
    "Ed25519": "rfc8032",
    "HMAC-SHA256": "rfc2104",
    "X25519": "rfc7748",
    "HKDF-SHA256": "rfc5869",
}

# Phrases the R1 review removed (docs/reviews/r1-fix-plan.md, D3).
STALE_R1_DESIGN = {
    "forward secrecy claimed as given": r"(?i)(?:gives|provides|ensures|achieves) forward secrecy",
    "non-repudiation claimed": r"(?i)non-?repudiation",
    "signature valid across implementations": r"(?i)stays valid across implementations",
    "window judged against the current clock only": r"more than 30 seconds from its own clock",
    "every FULL endpoint signs audit entries": r"(?i)(?:FULL|both|the) endpoints write a signed audit log|decisions of each endpoint",
}


def bib_keys(text):
    return set(re.findall(r"@\w+\{([^,\s]+),", text))


def cite_after(tex, word):
    """Citation keys of a \\cite that directly follows `word` (with ~ or a space)."""
    return re.findall(re.escape(word) + r"(?![-\w])~?\s*\\cite\{([^}]*)\}", tex)


class TestR1DesignFacts(unittest.TestCase):
    """R1-P2 AC: primitive RFC citations, forward secrecy not modelled, replay window
    rules, audit attribution and canonical JSON match the code and the models."""

    @classmethod
    def setUpClass(cls):
        cls.tex = design_tex()
        cls.text = prose(cls.tex)
        cls.sents = sentences(cls.tex)
        cls.bib = bib_keys(BIB.read_text(encoding="utf-8"))

    def one(self, *pats):
        hits = find_sentence(self.sents, *pats)
        self.assertEqual(len(hits), 1, f"want exactly one sentence matching {pats}: {hits}")
        return hits[0]

    # -- citations
    def test_each_primitive_cites_its_rfc_once(self):
        for word, key in PRIMITIVE_RFC.items():
            with self.subTest(primitive=word):
                self.assertEqual(cite_after(self.tex, word), [key])

    def test_cited_rfcs_are_in_the_bib(self):
        for key in PRIMITIVE_RFC.values():
            with self.subTest(key=key):
                self.assertIn(key, self.bib)

    def test_no_primitive_cites_a_wrong_rfc(self):
        # Rejection path: a swapped key is caught; empty input has no citation.
        swapped = r"Signatures use Ed25519~\cite{rfc7748}."
        self.assertEqual(cite_after(swapped, "Ed25519"), ["rfc7748"])
        self.assertNotEqual(cite_after(swapped, "Ed25519"), [PRIMITIVE_RFC["Ed25519"]])
        self.assertEqual(cite_after("", "Ed25519"), [])
        # "HMAC-SHA256" must not match inside "HKDF-SHA256" and the reverse.
        self.assertEqual(cite_after(r"HKDF-SHA256~\cite{rfc5869}", "HMAC-SHA256"), [])

    def test_crypto_code_uses_the_cited_primitives(self):
        src = CRYPTO_RS.read_text(encoding="utf-8")
        for fn in ("fn sign", "fn verify", "fn hmac_sha256", "fn hkdf_sha256", "fn x25519_shared"):
            with self.subTest(fn=fn):
                self.assertIn(fn, src)
        self.assertIn("hkdf_rfc5869_tc1", src)

    # -- forward secrecy
    def test_forward_secrecy_is_not_claimed_as_checked(self):
        s = self.one(r"forward secrecy")
        self.assertRegex(s, r"models do not check it")

    def test_models_have_no_forward_secrecy_query(self):
        # Ground truth for "our models do not check it": no long-term key is released
        # in a later phase of the LITE or FULL model.
        for pv in ("lite.pv", "full.pv"):
            src = re.sub(r"\(\*.*?\*\)", " ", (PROOFS / pv).read_text(encoding="utf-8"), flags=re.S)
            with self.subTest(model=pv):
                self.assertNotRegex(src, r"\bphase\s+\d")

    # -- replay window
    def test_window_is_judged_against_the_highest_clock(self):
        src = REPLAY_RS.read_text(encoding="utf-8")
        self.assertIn("let eff = now.max(self.high);", src)
        self.assertIn("eff.abs_diff(ts) > WINDOW_SECS", src)
        self.one(r"timestamp that is more than 30 seconds from the highest local clock value seen in the session")

    def test_nonce_eviction_rule(self):
        src = REPLAY_RS.read_text(encoding="utf-8")
        self.assertIn(".retain(|_, t| t.saturating_add(WINDOW_SECS) >= eff);", src)
        self.one(r"nonce stays in the window until its timestamp is more than 30 seconds behind the highest clock value")

    def test_window_constants_match_code(self):
        src = REPLAY_RS.read_text(encoding="utf-8")
        self.assertIn("pub const WINDOW_SECS: u64 = 30;", src)
        self.assertIn("pub const MAX_NONCES: usize = 1000;", src)
        self.assertRegex(self.text, r"at most 1000 live nonces")

    # -- audit
    def test_only_the_full_server_writes_audit_entries(self):
        # Ground truth: the FULL server owns the AuditLog; the client has none.
        owners = sorted(p.name for p in FULL_DIR.glob("*.rs")
                        if p.name != "audit.rs" and re.search(r"\bAuditLog\b", p.read_text(encoding="utf-8")))
        self.assertEqual(owners, ["server.rs"])
        self.assertIn("signed by the logger key", (FULL_DIR / "audit.rs").read_text(encoding="utf-8"))

    def test_audit_sentences_do_not_claim_every_endpoint(self):
        self.assertEqual(stale_hits(self.text, STALE_R1_DESIGN), [])

    # -- canonical JSON
    def test_canon_rule_matches_code(self):
        src = CANON_RS.read_text(encoding="utf-8")
        self.assertIn("code point order", src)
        self.assertIn("Floats are rejected", src)
        self.one(r"TMCP sorts keys by code point order")
        s = self.one(r"Canonical JSON gives one byte string for each record")
        self.assertRegex(s, r"sign and hash the same bytes")

    # -- stale phrases (rejection path, empty input)
    def test_stale_detector_catches_each_old_phrase(self):
        old = [
            "The ephemeral exchange gives forward secrecy.",
            "FULL non-repudiation comes from the signed audit entries.",
            "Canonical JSON gives one byte string, so a signature stays valid across implementations.",
            "It rejects a timestamp that is more than 30 seconds from its own clock.",
            "The FULL endpoints write a signed audit log.",
        ]
        for line, name in zip(old, STALE_R1_DESIGN):
            with self.subTest(line=line):
                self.assertEqual(stale_hits(line, STALE_R1_DESIGN), [name])
        self.assertEqual(stale_hits("", STALE_R1_DESIGN), [])


if __name__ == "__main__":
    unittest.main()
