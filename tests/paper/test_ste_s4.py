"""STE-S4 tests: ASD-STE100 rewrite of design.tex and intro.tex (stdlib only).

Run: python -I -m pytest tests/paper/test_ste_s4.py -q

Base text: `git show db07aa4:paper/sections/<file>`. Truth for the agent
of each passive -> active change: docs/spec.md.
"""

import importlib.util
import re
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECTIONS_DIR = ROOT / "paper" / "sections"
SPEC = ROOT / "docs" / "spec.md"
STE = ROOT / "scripts" / "ste_check.py"
ALLOW = ROOT / "scripts" / "ste_allow.txt"
W2 = ROOT / "tests" / "paper" / "test_sections_w2.py"
BASE_REF = "db07aa4"  # ste-rewrite when the developer branches were cut
FILES = ("design", "intro")

QUALIFIERS = (
    "not", "no", "only", "at most", "at least", "every", "each", "except",
    "unless", "if", "until", "about", "upper bound", "never", "without", "estimate",
)

# Qualifier drops checked by hand. Each drop names the new wording that keeps
# the meaning; the test fails if the drop count changes or the wording goes.
PINNED_DROPS = {
    ("design", "without"): (1, (
        # "A tool without a record is rejected" (spec 4: Strict rejects NoRecord)
        "rejects a tool with no record in strict mode",
    )),
}

ALLOWED_RULES = {"ing", "passive"}
# Reason prefixes for the categories the brief allows.
REASON_PREFIX = re.compile(
    r"^(?:technical (?:noun|term)|attack name|noun, not a verb form|preposition, not a verb form"
    r"|pronoun, not a verb form|agent unknown|state participle|outcome label|false positive)",
    re.I,
)


# ---------------------------------------------------------------- helpers
def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ste = load_module("ste_check_s4", STE)
w2 = load_module("test_sections_w2_s4", W2)


def strip_comments(text):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def norm(text):
    return re.sub(r"\s+", " ", text).strip()


ALLOW050 = load_module("adr050_allow_s4", ROOT / "tests" / "paper" / "adr050_allow.py")


def new_text(name):
    # ADR-050: paper-writing guide. The teaser and system figures, their pointer sentences
    # and the intro narrative sentence listed in adr050_allow are taken out; every other
    # word, number, cite and ref stays compared with the base.
    return ALLOW050.restore(name, (SECTIONS_DIR / f"{name}.tex").read_text(encoding="utf-8"))


def base_text(name):
    r = subprocess.run(
        ["git", "show", f"{BASE_REF}:paper/sections/{name}.tex"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if r.returncode != 0 or not r.stdout.strip():
        raise AssertionError(f"git show {BASE_REF}:{name}.tex failed: {r.stderr}")
    return r.stdout.replace("\r\n", "\n")


def cmd_args(text, cmd):
    """Multiset of comma-split arguments of \\cmd{...} (comments removed)."""
    out = []
    for m in re.finditer(r"\\" + cmd + r"\*?(?:\[[^\]]*\])*\{([^}]*)\}", strip_comments(text)):
        out += [k.strip() for k in m.group(1).split(",") if k.strip()] if cmd.startswith("cite") else [m.group(1)]
    return Counter(out)


def numbers(text):
    return Counter(re.findall(r"\d+(?:[.,]\d+)*", strip_comments(text)))


def qualifier_counts(text):
    t = strip_comments(text)
    out = {}
    for q in QUALIFIERS:
        rx = r"(?i)(?<![\w-])" + r"\s+".join(q.split()) + r"(?![\w-])"
        out[q] = len(re.findall(rx, t))
    return out


def number_cites(text):
    """{standalone number: sorted cite keys of each sentence that holds it}."""
    out = {}
    for sent in w2.tex_sentences(text):
        keys = sorted(cmd_args(sent, "cite[a-zA-Z]*").elements())
        bare = re.sub(r"\\(?:cite[a-zA-Z]*|ref|label|texttt)\*?\{[^}]*\}|\$[^$]*\$", " ", sent)
        for n in re.findall(r"(?<![\w-])\d+(?:[.,]\d+)*(?![\w-])", bare):
            out.setdefault(n, []).append(tuple(keys))
    return {k: sorted(v) for k, v in out.items()}


def raw_sentences(text):
    return [norm(s) for s in w2.tex_sentences(text) if norm(s)]


def allow_block(section):
    """[(rule, phrase, reason)] of the `# == section ==` block of ste_allow.txt."""
    lines = ALLOW.read_text(encoding="utf-8").splitlines()
    out, inside = [], False
    for raw in lines:
        line = raw.strip()
        head = re.match(r"#\s*==\s*(\S+)\s*==", line)
        if head:
            inside = head.group(1) == section
            continue
        if not inside or not line or line.startswith("#"):
            continue
        body, _, reason = line.partition("#")
        parts = body.split(None, 1)
        out.append((parts[0], parts[1].strip() if len(parts) > 1 else "", reason.strip()))
    return out


def findings(text, allow):
    return ste.check_text(text, "t", allow)[0]


def allow_without(allow, rule, phrase):
    pat = ste._phrase_re(phrase).pattern
    removed = [rx for rx in allow[rule] if rx.pattern == pat]
    if not removed:
        raise AssertionError(f"{rule} {phrase!r} not loaded by ste_check")
    copy = {r: list(v) for r, v in allow.items()}
    copy[rule].remove(removed[0])
    return copy


# ---------------------------------------------------------------- AC 1: meaning preservation
class TestMeaningPreserved(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = {f: base_text(f) for f in FILES}
        cls.new = {f: new_text(f) for f in FILES}

    def test_numbers_multiset_equal(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertEqual(numbers(self.new[f]), numbers(self.base[f]))

    def test_cite_ref_label_texttt_multisets_equal(self):
        for f in FILES:
            for cmd in ("cite[a-zA-Z]*", "ref", "label", "texttt"):
                with self.subTest(file=f, cmd=cmd):
                    self.assertEqual(cmd_args(self.new[f], cmd), cmd_args(self.base[f], cmd))

    def test_qualifiers_do_not_disappear(self):
        for f in FILES:
            b, n = qualifier_counts(self.base[f]), qualifier_counts(self.new[f])
            for q in QUALIFIERS:
                with self.subTest(file=f, qualifier=q):
                    drop, wording = PINNED_DROPS.get((f, q), (0, ()))
                    self.assertGreaterEqual(n[q], b[q] - drop, f"{q!r}: base {b[q]}, new {n[q]}")
                    if drop:
                        self.assertEqual(b[q] - n[q], drop, f"pinned drop of {q!r} changed; check by hand")
                        flat = norm(strip_comments(self.new[f]))
                        for w in wording:
                            self.assertIn(w, flat)

    def test_every_number_keeps_its_cites_in_the_same_sentence(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertEqual(number_cites(self.new[f]), number_cites(self.base[f]))

    def test_base_has_content(self):
        # null input guard: an empty base would make every multiset check pass
        for f in FILES:
            with self.subTest(file=f):
                self.assertGreater(len(self.base[f]), 500)
                self.assertTrue(numbers(self.base[f]))

    # -- rejection path: the helpers catch a meaning change
    def test_helpers_detect_a_changed_number(self):
        t = self.new["design"]
        self.assertNotEqual(numbers(t.replace("1000 live", "100 live")), numbers(t))

    def test_helpers_detect_a_lost_only(self):
        t = self.new["design"]
        lost = t.replace("allows a call only if", "allows a call if")
        self.assertLess(qualifier_counts(lost)["only"], qualifier_counts(t)["only"])

    def test_helpers_detect_a_moved_cite(self):
        t = self.new["intro"]
        moved = t.replace("endpoints~\\cite{kraishan2026drift}", "endpoints. See~\\cite{kraishan2026drift}")
        self.assertNotEqual(moved, t)
        self.assertNotEqual(number_cites(moved), number_cites(t))

    def test_helpers_on_empty_input(self):
        self.assertEqual(numbers(""), Counter())
        self.assertEqual(cmd_args("", "cite[a-zA-Z]*"), Counter())
        self.assertEqual(set(qualifier_counts("").values()), {0})
        self.assertEqual(number_cites(""), {})
        self.assertEqual(allow_block("no-such-section"), [])


# ---------------------------------------------------------------- AC 2: ste_check and allow entries
class TestSteCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.allow = ste.load_allow(str(ALLOW))
        cls.text = {f: new_text(f) for f in FILES}

    def test_ste_check_passes_on_both_files(self):
        r = subprocess.run(
            [sys.executable, "-I", str(STE)] + [str(SECTIONS_DIR / f"{f}.tex") for f in FILES],
            capture_output=True, text=True, errors="replace",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_allow_entries_have_reason_and_allowed_rule(self):
        for f in FILES:
            for rule, phrase, reason in allow_block(f):
                with self.subTest(file=f, entry=phrase):
                    self.assertIn(rule, ALLOWED_RULES)
                    self.assertTrue(phrase)
                    self.assertRegex(reason, REASON_PREFIX)

    def test_ing_entries_hold_an_ing_word(self):
        for f in FILES:
            for rule, phrase, _ in allow_block(f):
                if rule == "ing":
                    with self.subTest(file=f, entry=phrase):
                        self.assertRegex(phrase, r"(?i)\w+ing\b")

    def test_passive_entries_are_agentless(self):
        # an agent named with "by" means active voice was possible
        for f in FILES:
            for rule, phrase, _ in allow_block(f):
                if rule == "passive":
                    with self.subTest(file=f, entry=phrase):
                        self.assertNotRegex(phrase, r"(?i)\bby\b")

    def test_no_stale_allow_entry(self):
        """Each entry of the block must silence at least one finding in its own file."""
        for f in FILES:
            full = findings(self.text[f], self.allow)
            for rule, phrase, _ in allow_block(f):
                with self.subTest(file=f, entry=f"{rule} {phrase}"):
                    self.assertRegex(ste.clean(self.text[f]), ste._phrase_re(phrase))
                    less = findings(self.text[f], allow_without(self.allow, rule, phrase))
                    self.assertGreater(len(less), len(full), "entry silences nothing: stale or redundant")

    def test_block_does_not_repeat_a_shared_entry(self):
        shared = {(r, p.lower()) for r, p, _ in allow_block("shared")}
        for f in FILES:
            for rule, phrase, _ in allow_block(f):
                with self.subTest(file=f, entry=phrase):
                    self.assertNotIn((rule, phrase.lower()), shared)

    def test_stale_detector_rejects_a_fake_entry(self):
        # rejection path of the stale test: an entry with no match is caught
        self.assertIsNone(ste._phrase_re("ing frobnicating widget").search(ste.clean(self.text["design"])))


# ---------------------------------------------------------------- AC 3: pinned claim wording + agents
DESIGN_PINS = (
    "TMCP sorts keys by code point order.",
    "The output is compact, and numbers in signed fields are integers.",
    "The client checks that the certificate chains to a trusted issuer, has an expiry time in the future and is not revoked.",
    "The ephemeral exchange aims at forward secrecy, but our models do not check it.",
    "It rejects a timestamp that is more than 30 seconds from the highest local clock value seen in the session.",
    "The window holds at most 1000 live nonces, and the receiver rejects a new nonce when the window is full.",
    "A tool must match the record of the same name, in every mode, and a record that matches is the first pin of the tool.",
    "The client rejects a tool with no record in strict mode.",
    "In prompt mode it asks the user, and in permissive mode it pins the tool on first use.",
    "They pass each accepted registration of a server that is not revoked to a callback of the host.",
    "The MAC prevents a change of the context by a third party.",
    "The server allows a call only if the tool name is in the scope of the token.",
    "If no rule matches, the result is deny, and any deny rule wins.",
    "The client works in one of three modes: permissive, prompt or strict.",
    "If the definition hash differs from the pin, permissive mode warns, prompt mode asks and strict mode rejects.",
    "Strict and prompt modes reject it, and permissive mode warns.",
)
INTRO_PINS = (
    r"A study of six registries finds vulnerable servers and weak registry checks~\cite{li2026firstlook}.",
    "Related proposals fall into three groups.",
    r"ETDI signs versioned tool definitions~\cite{bhatt2025etdi}.",
    r"A registry blueprint adds Sigstore provenance and integrity of capability updates against rug pull,"
    r" replay and downgrade~\cite{mas2026registry}.",
    "Prompt mode asks the user.",
    "For a pinned server, strict and prompt modes reject a legacy reply.",
    "A stateful single-operator log only detects a split view, and only when one client sees both views.",
    r"Of 8,900 multi-version servers in the public registry, 51.1\,\% changed their advertised description,"
    r" packages or endpoints~\cite{kraishan2026drift}.",
    r"In the same set, 40.6\,\% made at least one silent change of meaning~\cite{kraishan2026drift}.",
)
OLD_WORDING = {
    "design": (
        "Keys are sorted by code point order",
        "a new nonce is rejected",
        "tool without a record is rejected",
        "A call is allowed only",
        "No matching rule means deny",
        "not expired or revoked",
    ),
    "intro": ("Existing proposals", "weak vetting"),
}


class TestPinnedClaims(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sents = {f: raw_sentences(new_text(f)) for f in FILES}
        cls.spec = SPEC.read_text(encoding="utf-8")

    def check_pins(self, f, pins):
        for p in pins:
            with self.subTest(file=f, pin=p[:50]):
                hits = [s for s in self.sents[f] if s.endswith(p) and (s == p or s.endswith(" " + p) or s.endswith("}" + p))]
                self.assertEqual(len(hits), 1, f"want exactly one sentence {p!r}")

    def test_design_pins(self):
        self.check_pins("design", DESIGN_PINS)

    def test_intro_pins(self):
        self.check_pins("intro", INTRO_PINS)

    def test_old_passive_wording_is_gone(self):
        for f, olds in OLD_WORDING.items():
            flat = norm(strip_comments(new_text(f)))
            for old in olds:
                with self.subTest(file=f, old=old):
                    self.assertNotIn(old, flat)

    def test_no_record_modes_follow_the_client_sentence(self):
        s = self.sents["design"]
        i = s.index("The client rejects a tool with no record in strict mode.")
        self.assertEqual(s[i + 1], "In prompt mode it asks the user, and in permissive mode it pins the tool on first use.")
        self.assertTrue(s[i - 1].startswith("A tool must match the record"))

    def test_prompt_sentence_follows_the_permissive_sentence(self):
        s = self.sents["intro"]
        i = s.index("Prompt mode asks the user.")
        self.assertTrue(s[i - 1].endswith("so LITE interoperates with plain MCP in permissive mode."))
        self.assertEqual(s[i + 1], "For a pinned server, strict and prompt modes reject a legacy reply.")

    # -- agents of the passive -> active changes, against docs/spec.md
    def test_agent_receiver_rejects_on_full_window(self):
        self.assertIn("The receiver rejects the message when", self.spec)
        self.assertIn("When 1000 nonces are live, a fresh message with a new nonce is rejected with `WindowFull`", self.spec)

    def test_agent_client_rejects_tool_with_no_record(self):
        self.assertIn("The client keeps the verified records of the latest handshake of each server", self.spec)
        self.assertIn("If the server has no such record: Strict rejects (`NoRecord`). Prompt asks the user and pins on approval. Permissive pins without a question.", self.spec)

    def test_agent_server_checks_scope(self):
        self.assertIn("The server checks, in this order:", self.spec)
        self.assertRegex(self.spec, r"The server checks, in this order:[^\n]*then the scope")
        self.assertIn("a call is allowed only if the tool name is in the `scope`", self.spec)

    def test_agent_tmcp_canon_sorts_keys(self):
        self.assertIn("Keys are sorted at every depth by their UTF-8 bytes (code point order)", self.spec)

    def test_agent_client_checks_certificate_expiry_and_revocation(self):
        self.assertIn("The client checks, in this order:", self.spec)
        self.assertIn("`now >= expires_at` is `Expired`", self.spec)
        self.assertRegex(self.spec, r"validity window \(`now >= expires_at` is `Expired`[^\n]*\), not revoked")

    def test_pin_callback_only_for_unrevoked_server(self):
        self.assertIn("the pin callback runs only if the server is not revoked", self.spec)


# ---------------------------------------------------------------- AC 4: paragraphs, semicolons, intro results
class TestShape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = {f: new_text(f) for f in FILES}

    def test_no_paragraph_over_six_sentences(self):
        for f in FILES:
            with self.subTest(file=f):
                bad = [x for x in findings(self.text[f], {}) if "R-b" in x]
                self.assertEqual(bad, [])

    def test_paragraph_limit_boundary(self):
        six = " ".join(f"The client checks item {i}." for i in range(6))
        seven = six + " The client checks item 6."
        self.assertFalse([x for x in findings(six, {}) if "R-b" in x])
        self.assertTrue([x for x in findings(seven, {}) if "R-b" in x])

    def test_no_semicolon_in_prose(self):
        for f in FILES:
            with self.subTest(file=f):
                self.assertNotIn(";", ste.clean(self.text[f]))

    def test_intro_has_no_uncited_result(self):
        self.assertEqual(w2.uncited_numbers(self.text["intro"]), [])

    def test_intro_points_to_eval(self):
        self.assertIn(r"Section~\ref{sec:eval} reports the measured results.", self.text["intro"])

    def test_intro_keeps_four_contribution_items(self):
        body = re.search(r"\\begin\{enumerate\}(.*?)\\end\{enumerate\}", self.text["intro"], re.S).group(1)
        self.assertEqual(len(re.findall(r"\\item\b", body)), 4)


if __name__ == "__main__":
    unittest.main()
