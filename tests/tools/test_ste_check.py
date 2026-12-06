"""S5: scripts/ste_check.py (ASD-STE100 sentence length, ADR-016).

Run from the worktree root: python -I -m unittest tests/tools/test_ste_check.py -v
Each case writes a temp .tex file under G:/pavii-ade/.cache/tmp/ste-tests and runs
the script in a subprocess, the same way the paper verify commands call it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "scripts", "ste_check.py")
TMP_BASE = "G:/pavii-ade/.cache/tmp/ste-tests"


def w(n, word="word"):
    return " ".join([word] * n)


class SteCheck(unittest.TestCase):
    def setUp(self):
        os.makedirs(TMP_BASE, exist_ok=True)
        self.dir = tempfile.mkdtemp(dir=TMP_BASE)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def tex(self, body, name="t.tex"):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        return p

    def run_ste(self, *args):
        r = subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            capture_output=True,
            timeout=60,
        )
        out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
        return r.returncode, out

    def assertPass(self, body, msg=None):
        rc, out = self.run_ste(self.tex(body))
        self.assertEqual(rc, 0, msg or out)
        self.assertIn("ste_check: OK", out)
        return out

    def assertFlags(self, body, line=None, words=None):
        p = self.tex(body)
        rc, out = self.run_ste(p)
        self.assertEqual(rc, 1, out)
        if line is not None:
            self.assertIn(f"{p}:{line}: ", out)
        if words is not None:
            self.assertIn(f": {words} words:", out)
        return out

    # --- AC: --self-test -------------------------------------------------
    def test_self_test_passes(self):
        rc, out = self.run_ste("--self-test")
        self.assertEqual(rc, 0, out)
        self.assertIn("self-test OK", out)

    # --- AC: report > 25 words, exit codes; boundary ------------------------
    def test_20_words_pass(self):
        out = self.assertPass(w(20) + ".")
        self.assertIn("(1 sentences)", out)

    def test_25_words_pass_boundary(self):
        self.assertPass(w(25) + ".")

    def test_26_words_fail_boundary(self):
        self.assertFlags(w(26) + ".", line=1, words=26)

    def test_30_words_fail(self):
        self.assertFlags(w(30) + ".", line=1, words=30)

    def test_each_long_sentence_reported(self):
        out = self.assertFlags(w(30) + ".\n" + w(5) + ".\n" + w(27) + ".\n", words=30)
        self.assertEqual(out.count(" words: "), 2, out)
        self.assertIn(":3: 27 words:", out)

    def test_no_trailing_period_still_checked(self):
        self.assertFlags(w(26), line=1, words=26)

    # --- empty / null input ----------------------------------------------
    def test_empty_file(self):
        out = self.assertPass("")
        self.assertIn("(0 sentences)", out)

    def test_only_comments(self):
        out = self.assertPass("% " + w(40) + "\n%% " + w(40) + ".\n")
        self.assertIn("(0 sentences)", out)

    def test_no_args_is_usage_error(self):
        rc, out = self.run_ste()
        self.assertEqual(rc, 2, out)
        self.assertIn("Usage", out)

    # --- comments and escapes ----------------------------------------------
    def test_trailing_comment_ignored(self):
        self.assertPass(w(10) + ". % " + w(40) + "\n")

    def test_escaped_percent_is_not_comment(self):
        # "5\% more words." keeps the rest of the line: 24 + 3 = 27 words.
        self.assertFlags(w(24) + " 5\\% more words here.", line=1)

    def test_escaped_percent_short_passes(self):
        self.assertPass("It costs 5\\% more.")

    def test_comment_after_line_break_macro(self):
        # "\\%" is a line break followed by a real comment.
        self.assertPass(w(10) + " \\\\% " + w(40) + "\n" + "Next.")

    # --- math --------------------------------------------------------------
    def test_inline_math_many_tokens_not_counted(self):
        self.assertPass("Let $" + w(40, "a +") + "$ hold for all " + w(10) + ".")

    def test_inline_paren_math_not_counted(self):
        self.assertPass("Let \\(" + w(40, "x") + "\\) hold.")

    def test_display_math_brackets_not_counted(self):
        self.assertPass("We have\n\\[\n" + w(40, "x =") + "\n\\]\nwhich is fine.")

    def test_double_dollar_not_counted(self):
        self.assertPass("We have $$" + w(40, "y") + "$$ now.")

    def test_equation_star_ignored(self):
        self.assertPass("Thus\n\\begin{equation*}\n" + w(40, "z") + "\n\\end{equation*}\nholds.")

    def test_escaped_dollar_is_text(self):
        # \$ is not math: words between two \$ count.
        self.assertFlags("It costs \\$5 and " + w(25) + " \\$6.", line=1)

    # --- citations / commands ----------------------------------------------
    def test_cite_multi_key_mid_sentence_removed(self):
        self.assertPass(w(12) + " \\cite{alpha,beta,gamma} " + w(13) + ".")

    def test_cite_with_option_removed(self):
        self.assertPass(w(24) + " \\cite[p.~3]{a, b}.")

    def test_emph_keeps_brace_text(self):
        self.assertFlags("\\emph{" + w(26) + "}.", line=1, words=26)

    def test_nested_textbf_emph_keeps_text(self):
        self.assertFlags(w(25) + " \\textbf{\\emph{x}}.", line=1, words=26)

    def test_nested_textbf_emph_short_passes(self):
        self.assertPass("A \\textbf{\\emph{bold}} word.")

    def test_command_names_not_counted(self):
        self.assertPass(w(23) + " \\noindent\\textit{one} \\hfill two.")

    # --- sentence splitting ------------------------------------------------
    def test_abbreviations_do_not_split(self):
        # 40 words total in one sentence if abbreviations do not split it.
        body = (
            "See Fig. 3 and Sec. II, e.g. the case, i.e. the result, as Smith et al. "
            "show; " + w(26) + "."
        )
        self.assertFlags(body, line=1)

    def test_abbreviations_short_sentence_passes(self):
        out = self.assertPass("Fig. 3 and Sec. II show e.g. this, i.e. that, per Li et al. here. Next.")
        self.assertIn("(2 sentences)", out)

    def test_decimal_number_does_not_split(self):
        out = self.assertPass("The delay is 1.5 ms and 2.25 s. Done.")
        self.assertIn("(2 sentences)", out)

    def test_decimal_numbers_in_long_sentence(self):
        self.assertFlags(w(12) + " 1.5 ms " + w(12) + ".", line=1, words=26)

    def test_question_mark_ends_sentence(self):
        out = self.assertPass(w(15) + "? " + w(15) + ".")
        self.assertIn("(2 sentences)", out)

    def test_exclamation_ends_sentence(self):
        out = self.assertPass(w(15) + "! " + w(15) + ".")
        self.assertIn("(2 sentences)", out)

    def test_three_line_sentence_reports_first_line(self):
        body = "Short one.\n\n" + w(10) + "\n" + w(10) + "\n" + w(10) + ".\n"
        self.assertFlags(body, line=3, words=30)

    def test_blank_line_ends_sentence(self):
        out = self.assertPass(w(15) + "\n\n" + w(15) + ".")
        self.assertIn("(2 sentences)", out)

    def test_blank_line_with_spaces_ends_sentence(self):
        self.assertPass(w(15) + "\n   \n" + w(15) + ".")

    def test_heading_ends_sentence(self):
        self.assertPass("\\section{Intro}\n" + w(20) + ".")

    def test_etc_at_sentence_end_splits(self):
        # "etc." that ends a sentence should end it (15 + 15 words, two sentences).
        self.assertPass(w(14) + " etc. " + "Then " + w(14) + ".")

    def test_line_number_after_escapes(self):
        # Escapes like \& on earlier lines must not shift the reported line.
        body = "A" + " \\&" * 12 + " B.\n" + w(30) + ".\n"
        self.assertFlags(body, line=2, words=30)

    def test_line_number_after_line_breaks(self):
        body = "One\\\\ two\\\\ three\\\\ four\\\\ five.\n\n" + w(30) + ".\n"
        self.assertFlags(body, line=3, words=30)

    # --- ignored regions ---------------------------------------------------
    def test_after_bibliography_ignored(self):
        self.assertPass("Ok.\n\\bibliographystyle{IEEEtran}\n\\bibliography{refs}\n" + w(40) + ".")

    def test_thebibliography_ignored(self):
        self.assertPass(
            "Ok.\n\\begin{thebibliography}{9}\n\\bibitem{a} " + w(40) + ".\n\\end{thebibliography}\n"
        )

    def test_tabular_ignored(self):
        self.assertPass("Ok.\n\\begin{tabular}{ll}\n" + w(40) + " \\\\\n\\end{tabular}\nDone.")

    def test_figure_star_ignored(self):
        self.assertPass(
            "Ok.\n\\begin{figure*}[t]\n\\centering\n\\caption{" + w(40) + ".}\n\\end{figure*}\nDone."
        )

    def test_lstlisting_ignored(self):
        self.assertPass("Ok.\n\\begin{lstlisting}\n" + w(40) + " $ % {\n\\end{lstlisting}\nDone.")

    def test_verbatim_ignored(self):
        self.assertPass("Ok.\n\\begin{verbatim}\n" + w(40) + ".\n\\end{verbatim}\nDone.")

    def test_text_after_ignored_env_still_checked(self):
        self.assertFlags("\\begin{table}\nx\n\\end{table}\n" + w(30) + ".", line=4, words=30)

    # --- files and paths ---------------------------------------------------
    def test_missing_file_clear_error(self):
        p = os.path.join(self.dir, "nope.tex")
        rc, out = self.run_ste(p)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("nope.tex", out)
        self.assertNotIn("Traceback", out, "missing file should give a clear message, not a traceback")

    def test_path_with_spaces(self):
        os.makedirs(os.path.join(self.dir, "dir with spaces"))
        p = self.tex(w(30) + ".", os.path.join("dir with spaces", "my file.tex"))
        rc, out = self.run_ste(p)
        self.assertEqual(rc, 1, out)
        self.assertIn(p + ":1: 30 words:", out)

    @unittest.skipUnless(os.name == "nt", "Windows path")
    def test_windows_backslash_path(self):
        p = self.tex(w(30) + ".").replace("/", "\\")
        self.assertIn("\\", p)
        rc, out = self.run_ste(p)
        self.assertEqual(rc, 1, out)
        self.assertIn(p + ":1: 30 words:", out)

    def test_multiple_files_report_each_name(self):
        a = self.tex(w(30) + ".", "a.tex")
        b = self.tex("Fine.", "b.tex")
        c = self.tex("Ok.\n" + w(26) + ".", "c.tex")
        rc, out = self.run_ste(a, b, c)
        self.assertEqual(rc, 1, out)
        self.assertIn(a + ":1: 30 words:", out)
        self.assertIn(c + ":2: 26 words:", out)
        self.assertNotIn(b + ":", out)

    def test_multiple_clean_files_pass(self):
        a = self.tex("One.", "a.tex")
        b = self.tex("Two. Three.", "b.tex")
        rc, out = self.run_ste(a, b)
        self.assertEqual(rc, 0, out)
        self.assertIn("(3 sentences)", out)

    # --- UTF-8 ---------------------------------------------------------------
    def test_utf8_short_passes(self):
        self.assertPass("The café result — as noted — is fine.")

    def test_utf8_long_sentence_reported(self):
        out = self.assertFlags("Le café — " + w(26) + " été.", line=1)
        self.assertNotIn("Traceback", out)

    def test_utf8_non_cp1252_long_sentence_reported(self):
        # Greek and arrows are outside cp1252; the report line must still print.
        out = self.assertFlags("The α → β map " + w(26) + ".", line=1)
        self.assertNotIn("Traceback", out)


# =============================================================================
# STE-S0: rules R-b R-c R-e R-h R-i R-j R-n, captions, allow-list
# =============================================================================

import re as _re

FINDING = _re.compile(r"^(?P<line>\d+): (?P<rule>R-[a-z]): (?P<detail>.*)$")


class _SteRulesBase(unittest.TestCase):
    """Helpers only. Each case runs the script in a subprocess on a temp .tex file."""

    script = SCRIPT

    def setUp(self):
        os.makedirs(TMP_BASE, exist_ok=True)
        self.dir = tempfile.mkdtemp(dir=TMP_BASE)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def tex(self, body, name="t.tex"):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        return p

    def run_ste(self, *args, script=None):
        r = subprocess.run(
            [sys.executable, "-I", script or self.script, *args],
            capture_output=True,
            timeout=60,
        )
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")

    def check(self, body, script=None, name="t.tex"):
        """Return (rc, [(line, rule, detail)], stdout+stderr, path)."""
        p = self.tex(body, name)
        rc, out, err = self.run_ste(p, script=script)
        found = []
        for ln in out.splitlines():
            if ln.startswith(p + ":"):
                m = FINDING.match(ln[len(p) + 1 :])
                if m:
                    found.append((int(m.group("line")), m.group("rule"), m.group("detail")))
        self.assertNotIn("Traceback", out + err)
        return rc, found, out + err, p

    def rules(self, body, script=None):
        rc, found, out, _ = self.check(body, script)
        self.assertEqual(rc, 1 if found else 0, out)
        return [r for _, r, _ in found]

    def assertOnly(self, body, expected, script=None):
        self.assertEqual(self.rules(body, script), expected)

    def assertClean(self, body, script=None):
        rc, found, out, _ = self.check(body, script)
        self.assertEqual((rc, found), (0, []), out)
        self.assertIn("ste_check: OK", out)

    def assertAt(self, body, line, rule, detail=None, script=None):
        rc, found, out, _ = self.check(body, script)
        self.assertEqual(rc, 1, out)
        hits = [f for f in found if f[1] == rule]
        self.assertTrue(hits, out)
        self.assertEqual(hits[0][0], line, out)
        if detail is not None:
            self.assertIn(detail, hits[0][2], out)
        return found

    def assertExit2(self, line=None):
        rc, out, err = self.run_ste(self.tex("Fine."))
        self.assertEqual(rc, 2, out + err)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("ste_check: OK", out)
        if line is not None:
            self.assertIn(f"ste_allow.txt:{line}:", err)


class SteAllowCopy(_SteRulesBase):
    """Runs a temp copy of the script so the allow file can be swapped."""

    def setUp(self):
        super().setUp()
        self.sdir = os.path.join(self.dir, "scripts")
        os.makedirs(self.sdir)
        self.script = os.path.join(self.sdir, "ste_check.py")
        shutil.copyfile(SCRIPT, self.script)

    def allow(self, text):
        with open(os.path.join(self.sdir, "ste_allow.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


S4 = " ".join(["A b."] * 4)
S6 = " ".join(["A b."] * 6)
S7 = " ".join(["A b."] * 7)
FIG = "\\begin{figure}\n\\caption{%s}\n\\end{figure}\n"


class SteParagraphRule(_SteRulesBase):
    """R-b: more than 6 sentences in one paragraph."""

    def test_rb_6_sentences_pass_boundary(self):
        self.assertClean(S6)

    def test_rb_7_sentences_fail_boundary(self):
        rc, found, out, p = self.check(S7)
        self.assertEqual(rc, 1, out)
        self.assertIn(p + ":1: R-b: paragraph has 7 sentences", out)

    def test_rb_reported_at_paragraph_first_line(self):
        self.assertAt("Intro.\n\nA b. A b.\nA b. A b.\nA b. A b.\nA b.\n", 3, "R-b")

    def test_rb_leading_blank_lines_line_number(self):
        self.assertAt("\n\n\n" + S7, 4, "R-b")

    def test_rb_blank_line_splits(self):
        self.assertClean(S4 + "\n\n" + S4)

    def test_rb_whitespace_blank_line_splits(self):
        self.assertClean(S4 + "\n  \t\n" + S4)

    def test_rb_heading_splits(self):
        self.assertClean(S4 + "\n\\section{Next}\n" + S4)

    def test_rb_item_splits(self):
        self.assertClean("\\begin{itemize}\n\\item " + S4 + "\n\\item " + S4 + "\n\\end{itemize}")

    def test_rb_enumerate_begin_end_split(self):
        self.assertClean(S4 + "\n\\begin{enumerate}\n\\item " + S4 + "\n\\end{enumerate}\n" + S4)

    def test_rb_inparaitem_splits(self):
        self.assertClean(S4 + " \\begin{inparaitem} " + S4 + " \\end{inparaitem} " + S4)

    def test_rb_description_splits(self):
        self.assertClean(S4 + " \\begin{description} " + S4 + " \\end{description} " + S4)

    def test_rb_itemize_star_splits(self):
        self.assertClean(S4 + " \\begin{itemize*} \\item " + S4 + " \\end{itemize*}")

    def test_rb_other_env_does_not_split(self):
        self.assertOnly(S4 + " \\begin{quote} " + S4 + " \\end{quote}", ["R-b"])

    def test_rb_not_on_caption(self):
        self.assertClean(FIG % S7)

    def test_rb_table_cells_exempt(self):
        self.assertClean("\\begin{table}\n\\begin{tabular}{l}\n" + S7 + "\n\\end{tabular}\n\\end{table}\n")

    def test_rb_and_ra_together(self):
        rc, found, out, _ = self.check(S6 + " " + w(26) + ".")
        self.assertEqual(rc, 1, out)
        self.assertIn(":1: 26 words:", out)
        self.assertIn(":1: R-b: paragraph has 7 sentences", out)


class SteIngRule(_SteRulesBase):
    """R-e: -ing words of 5 letters or more."""

    def test_re_flags_using(self):
        self.assertAt("We are using it.", 1, "R-e", "-ing word 'using'")

    def test_re_5_letters_flag_boundary(self):
        self.assertOnly("We do doing.", ["R-e"])

    def test_re_4_letters_pass_boundary(self):
        self.assertClean("A ring and a king sing.")

    def test_re_hyphenated_word_one_finding(self):
        rc, found, out, _ = self.check("A rate-limiting rule holds.")
        self.assertEqual([(r, d) for _, r, d in found], [("R-e", "-ing word 'rate-limiting'")], out)

    def test_re_ingot_not_flagged(self):
        self.assertClean("The ingots hold.")

    def test_re_real_allow_file_exempts(self):
        # scripts/ste_allow.txt lists `ing during` and `ing encoding`.
        self.assertClean("During the run the encoding holds.")

    def test_re_caption(self):
        self.assertAt("Text.\n" + FIG % "Nodes sending keys.", 3, "R-e", "'sending'")

    def test_re_line_number(self):
        self.assertAt("One.\nTwo.\nWe keep sending it.\n", 3, "R-e")

    def test_re_in_math_ignored(self):
        self.assertClean("Let $x_{sending}$ hold.")

    def test_re_in_comment_ignored(self):
        self.assertClean("Fine. % sending things")


class StePassiveRule(_SteRulesBase):
    """R-c: be + up to 2 adverbs + participle; has/have/had (not) been."""

    def test_rc_simple(self):
        self.assertAt("The key was signed.", 1, "R-c", "passive voice 'was signed'")

    def test_rc_irregular(self):
        self.assertOnly("The result is shown.", ["R-c"])

    def test_rc_two_adverbs_flag_boundary(self):
        self.assertOnly("It was not also signed.", ["R-c"])

    def test_rc_ly_adverb(self):
        self.assertOnly("It is quickly signed.", ["R-c"])

    def test_rc_three_adverbs_pass_boundary(self):
        self.assertClean("It was not also only signed.")

    def test_rc_perfect(self):
        self.assertOnly("It has been there.", ["R-c"])

    def test_rc_perfect_not(self):
        self.assertOnly("They have not been there.", ["R-c"])

    def test_rc_had_been(self):
        self.assertOnly("It had been there.", ["R-c"])

    def test_rc_active_pass(self):
        self.assertClean("The node signed it.")

    def test_rc_adjective_pass(self):
        self.assertClean("The key is green.")

    def test_rc_case_insensitive(self):
        self.assertOnly("WAS SIGNED.", ["R-c"])

    def test_rc_caption(self):
        self.assertAt("Text.\n" + FIG % "Keys are signed.", 3, "R-c")

    def test_rc_line_number_split_across_lines(self):
        self.assertAt("One.\nThe key was\nsigned.", 2, "R-c")


class StePhrasalRule(_SteRulesBase):
    """R-h: fixed phrasal verbs, inflections, at most 3 tokens between, no punctuation."""

    def test_rh_adjacent(self):
        self.assertAt("We carry out the test.", 1, "R-h", "phrasal verb 'carry out'")

    def test_rh_inflections(self):
        for verb in ("carries", "carried"):
            with self.subTest(verb=verb):
                self.assertIn("R-h", self.rules(f"It {verb} out the test."))

    def test_rh_irregular_inflection(self):
        self.assertOnly("He took over the role.", ["R-h"])

    def test_rh_3_tokens_between_flag_boundary(self):
        self.assertAt("We set the red flag up.", 1, "R-h", "'set the red flag up'")

    def test_rh_4_tokens_between_pass_boundary(self):
        self.assertClean("We set the big red flag up.")

    def test_rh_comma_blocks(self):
        self.assertClean("We set it, up to now.")

    def test_rh_period_blocks(self):
        self.assertClean("We set it. Up it goes.")

    def test_rh_wrong_particle_pass(self):
        self.assertClean("We set it down.")

    def test_rh_hyphen_compound_pass(self):
        self.assertClean("The set-up holds.")

    def test_rh_upper_case(self):
        self.assertOnly("Carry Out the test.", ["R-h"])

    def test_rh_caption(self):
        self.assertAt("Text.\n" + FIG % "We carry out the test.", 3, "R-h")

    def test_rh_line_number_across_lines(self):
        self.assertAt("One.\n\nWe point\nout a gap.", 3, "R-h")


class SteSemicolonRule(_SteRulesBase):
    """R-i: semicolons in prose."""

    def test_ri_prose(self):
        self.assertAt("A b; c d.", 1, "R-i", "semicolon")

    def test_ri_two_semicolons_two_findings(self):
        self.assertOnly("A b; c d; e f.", ["R-i", "R-i"])

    def test_ri_none_pass(self):
        self.assertClean("A b, c d.")

    def test_ri_math_ignored(self):
        self.assertClean("Let $a;b$ hold.")

    def test_ri_cite_ref_ignored(self):
        self.assertClean("See \\cite{a;b} and \\ref{x;y} now.")

    def test_ri_comment_ignored(self):
        self.assertClean("Fine. % a; b")

    def test_ri_table_ignored(self):
        self.assertClean("\\begin{table}\n\\begin{tabular}{l}\na; b\n\\end{tabular}\n\\end{table}\nOk.")

    def test_ri_caption(self):
        self.assertAt("Text.\n" + FIG % "A b; c d.", 3, "R-i")

    def test_ri_line_number(self):
        self.assertAt("One.\n\nTwo.\nA b; c d.", 4, "R-i")


class SteContractionRule(_SteRulesBase):
    """R-j: contractions, straight or curly apostrophe."""

    def test_rj_each_form(self):
        for word in ("doesn't", "we're", "they've", "we'll", "I'd", "I'm", "it's", "that's",
                     "there's", "here's", "what's", "who's", "let's", "Let's", "IT'S"):
            with self.subTest(word=word):
                rc, found, out, _ = self.check(f"Then {word} ok.")
                self.assertEqual([(r, d) for _, r, d in found], [("R-j", f"contraction '{word}'")], out)

    def test_rj_curly_apostrophe(self):
        for word in ("doesn\u2019t", "we\u2019re", "it\u2019s"):
            with self.subTest(word=word):
                self.assertOnly(f"Then {word} ok.", ["R-j"])

    def test_rj_possessive_pass(self):
        self.assertClean("The node's key and the user\u2019s key hold.")

    def test_rj_latex_quotes_pass(self):
        self.assertClean("``Quoted'' text, and ``it'' too.")

    def test_rj_caption(self):
        self.assertAt("Text.\n" + FIG % "It doesn't hold.", 3, "R-j")

    def test_rj_line_number(self):
        self.assertAt("One.\nTwo.\n\nIt won't hold.", 4, "R-j")

    def test_rj_cite_ignored(self):
        self.assertClean("See \\cite{it's} now.")


class SteComplexRule(_SteRulesBase):
    """R-n: complex words with the simple replacement printed."""

    def test_rn_each_word_and_replacement(self):
        cases = (
            ("utilize", "use"), ("utilizes", "use"), ("utilized", "use"),
            ("facilitate", "help"), ("facilitates", "help"),
            ("commence", "start"), ("commenced", "start"),
            ("prior to", "before"), ("in order to", "to"), ("approximately", "about"),
            ("sufficient", "enough"), ("numerous", "many"), ("subsequently", "then"),
        )
        for word, use in cases:
            with self.subTest(word=word):
                rc, found, out, p = self.check(f"Then {word} go.")
                self.assertIn(f"{p}:1: R-n: '{word}' -> use '{use}'", out)

    def test_rn_ing_form_also_re(self):
        self.assertEqual(sorted(self.rules("We are utilizing it.")), ["R-e", "R-n"])

    def test_rn_multiword_across_line_break(self):
        rc, found, out, p = self.check("We act prior\nto it.")
        self.assertIn(f"{p}:1: R-n: 'prior to' -> use 'before'", out)

    def test_rn_word_boundary_pass(self):
        self.assertClean("It is insufficient and innumerous.")

    def test_rn_simple_words_pass(self):
        self.assertClean("We use many keys to help.")

    def test_rn_case_insensitive(self):
        self.assertOnly("Utilize it.", ["R-n"])

    def test_rn_caption(self):
        self.assertAt("Text.\n" + FIG % "We utilize keys.", 3, "R-n")

    def test_rn_line_number(self):
        self.assertAt("One.\n\nTwo.\n\nWe utilize it.", 5, "R-n")


class SteCaptions(_SteRulesBase):
    """Captions: word rules only; table cells exempt; math/cite/ref/comments blanked."""

    def test_caption_no_ra(self):
        self.assertClean(FIG % (w(40) + "."))

    def test_caption_all_word_rules(self):
        cap = "It is signed; we utilize it, carry out tests, keep sending, and it's ok."
        self.assertEqual(sorted(self.rules(FIG % cap)), ["R-c", "R-e", "R-h", "R-i", "R-j", "R-n"])

    def test_caption_in_table_checked_but_cells_exempt(self):
        body = ("\\begin{table}\n\\caption{Keys are signed.}\n\\begin{tabular}{l}\n"
                "is signed; we utilize it's\\\\\n\\end{tabular}\n\\end{table}\n")
        rc, found, out, _ = self.check(body)
        self.assertEqual([(ln, r) for ln, r, _ in found], [(2, "R-c")], out)

    def test_caption_math_cite_ref_comment_blanked(self):
        self.assertClean(FIG % "Map $a;b$ by \\cite{it's} and \\ref{x;y} % we utilize\n now.")

    def test_caption_nested_braces(self):
        self.assertOnly(FIG % "The \\emph{key} is signed.", ["R-c"])

    def test_caption_multiline_line_number(self):
        body = "Text.\n\\begin{figure}\n\\caption{A short\nline and then\nit is signed.}\n\\end{figure}\n"
        self.assertAt(body, 5, "R-c")

    def test_caption_star_and_optional_arg(self):
        self.assertOnly("\\begin{figure}\\caption*[short]{We utilize keys.}\\end{figure}", ["R-n"])

    def test_table_cells_exempt_all_rules(self):
        cell = "It is signed; we utilize it, carry out tests, keep sending, and it's " + w(30)
        self.assertClean("\\begin{table}\n\\begin{tabular}{l}\n" + cell + "\\\\\n\\end{tabular}\n\\end{table}\n")


class SteRulesIO(_SteRulesBase):
    """Exit codes, empty and UTF-8 input, Windows paths, output format."""

    def test_empty_input(self):
        rc, found, out, _ = self.check("")
        self.assertEqual((rc, found), (0, []), out)
        self.assertIn("ste_check: OK (0 sentences)", out)

    def test_whitespace_only_input(self):
        self.assertClean("\n\n   \n")

    def test_utf8_rule_finding(self):
        self.assertAt("Le café — α → β.\nWe utilize the café.\n", 2, "R-n", "'utilize' -> use 'use'")

    def test_utf8_curly_quotes_text_pass(self):
        self.assertClean("The \u201cnode\u201d key — α → β — holds.")

    def test_word_rule_only_exit_1(self):
        rc, found, out, _ = self.check("A b; c d.")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("ste_check: OK", out)

    def test_findings_sorted_by_line(self):
        rc, found, out, _ = self.check("We utilize it.\nA b; c.\nIt doesn't.\n")
        self.assertEqual([(ln, r) for ln, r, _ in found], [(1, "R-n"), (2, "R-i"), (3, "R-j")], out)

    def test_output_format(self):
        rc, found, out, p = self.check("A b; c d.")
        self.assertEqual(out.strip().splitlines(), [p + ":1: R-i: semicolon"])

    @unittest.skipUnless(os.name == "nt", "Windows path")
    def test_windows_backslash_path_rule_finding(self):
        p = self.tex("Text.\nA b; c d.").replace("/", "\\")
        self.assertNotIn("/", p)
        rc, out, err = self.run_ste(p)
        self.assertEqual(rc, 1, out + err)
        self.assertIn(p + ":2: R-i: semicolon", out)

    def test_real_allow_file_loads(self):
        rc, found, out, _ = self.check("Fine.")
        self.assertEqual(rc, 0, out)


class SteAllowList(SteAllowCopy):
    """Allow file next to the script: `<rule> <phrase>  # <reason>`."""

    def test_missing_allow_file_is_empty(self):
        self.assertFalse(os.path.exists(os.path.join(self.sdir, "ste_allow.txt")))
        self.assertOnly("During the run.", ["R-e"])

    def test_empty_allow_file(self):
        self.allow("")
        self.assertOnly("During the run.", ["R-e"])

    def test_comments_and_blank_lines_ok(self):
        self.allow("# header\n\n   \n# more\ning during  # preposition\n")
        self.assertClean("During the run.")

    def test_ing_exempt(self):
        self.allow("ing sending  # test\n")
        self.assertClean("Keep sending it.")

    def test_ing_case_insensitive(self):
        self.allow("ing SENDING  # test\n")
        self.assertClean("Keep Sending it.")

    def test_ing_word_boundary(self):
        self.allow("ing using  # test\n")
        self.assertOnly("It is causing it.", ["R-e"])

    def test_ing_whitespace_normalised(self):
        self.allow("ing   tool \t  poisoning  # attack name\n")
        self.assertClean("It is tool\npoisoning here.")

    def test_ing_phrase_exempts_only_matched_span(self):
        self.allow("ing tool poisoning  # attack name\n")
        rc, found, out, _ = self.check("Tool poisoning and semantic poisoning hold.")
        self.assertEqual([d for _, _, d in found], ["-ing word 'poisoning'"], out)

    def test_ing_allow_does_not_exempt_other_rules(self):
        self.allow("ing sending  # test\n")
        self.assertOnly("It is signed; keep sending.", ["R-c", "R-i"])

    def test_passive_exempt(self):
        self.allow("passive is signed  # test\n")
        self.assertClean("The key is signed.")

    def test_passive_allow_only_own_rule(self):
        self.allow("passive was carried  # test\n")
        self.assertOnly("The test was carried out.", ["R-h"])

    def test_phrasal_exempt_only_own_rule(self):
        self.allow("phrasal carried out  # test\n")
        self.assertOnly("The test was carried out.", ["R-c"])

    def test_semicolon_exempt(self):
        self.allow("semicolon b ; c  # test\n")
        self.assertClean("A b ; c d.")

    def test_semicolon_allow_only_own_rule(self):
        self.allow("semicolon b ; c  # test\n")
        self.assertOnly("A b ; c is signed.", ["R-c"])

    def test_complex_exempt(self):
        self.allow("complex in order to  # test\n")
        self.assertClean("We act in order to win.")

    def test_complex_allow_only_own_rule(self):
        self.allow("complex utilizing  # test\n")
        self.assertOnly("We are utilizing it.", ["R-e"])

    def test_allow_applies_in_caption(self):
        self.allow("passive is signed  # test\n")
        self.assertClean(FIG % "The key is signed.")

    def test_contraction_not_allowable_exit_2(self):
        self.allow("# c\ncontraction it's  # no\n")
        self.assertExit2(line=2)

    def test_paragraph_rule_not_allowable_exit_2(self):
        self.allow("paragraph A b  # no\n")
        self.assertExit2(line=1)

    def test_missing_reason_exit_2_with_line(self):
        self.allow("# a\n# b\ning sending\n")
        self.assertExit2(line=3)

    def test_empty_reason_exit_2(self):
        self.allow("ing sending  #   \n")
        self.assertExit2(line=1)

    def test_unknown_rule_exit_2_with_line(self):
        self.allow("ing during  # ok\nfoo bar  # reason\n")
        self.assertExit2(line=2)

    def test_missing_phrase_exit_2(self):
        self.allow("ing  # reason\n")
        self.assertExit2(line=1)

    def test_bad_allow_file_blocks_empty_input(self):
        self.allow("bad\n")
        rc, out, err = self.run_ste(self.tex(""))
        self.assertEqual(rc, 2, out + err)
        self.assertNotIn("Traceback", out + err)


if __name__ == "__main__":
    unittest.main()
