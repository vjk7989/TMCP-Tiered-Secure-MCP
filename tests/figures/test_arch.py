#!/usr/bin/env python3
"""FG1: checks for paper/figures/arch.{svg,pdf} plus unit tests of the checker.

Run: python -I tests/figures/test_arch.py -v
"""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_figure  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
FIG = os.path.join(ROOT, "paper", "figures")
SVG = os.path.join(FIG, "arch.svg")
PDF = os.path.join(FIG, "arch.pdf")
SCRATCH = os.path.normpath("G:/pavii-ade/.cache/tmp/figtests")
MAX_W, MAX_H = 672, 288
TERMS = ["Host", "PDP", "PEP", "audit log", "trust store", "permissioned ledger",
         "transparency log", "light proof", "MAC", "nonce"]


def good_svg(body_extra="", text_attrs='font-size="10"', width=200, height=100,
             accents=1, text="Host PDP"):
    """A small SVG that satisfies every check unless altered."""
    accent = "".join(
        '<rect x="%d" y="5" width="10" height="10" fill="rgba(191,69,32,0.08)" '
        'stroke="#bf4520"/>' % (5 + 15 * i) for i in range(accents))
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
        'viewBox="0 0 %d %d">'
        '<rect width="%d" height="%d" fill="#ffffff"/>'
        '<g font-family="sans-serif">%s'
        '<rect x="100" y="5" width="40" height="20" fill="#fff" stroke="#2d3142"/>'
        '<path d="M 10,60 H 90" stroke="#2d3142" fill="none"/>'
        '<path d="M 10,80 H 90" stroke="#4f5d75" fill="none" stroke-dasharray="4,3"/>'
        '<text x="20" y="50" %s>%s</text>%s</g></svg>'
        % (width, height, width, height, width, height, accent, text_attrs, text,
           body_extra))


class CheckerUnitTests(unittest.TestCase):
    """The checker must reject each defect on its own and accept a clean SVG."""

    @classmethod
    def setUpClass(cls):
        os.makedirs(SCRATCH, exist_ok=True)

    def run_check(self, name, content, **kw):
        path = os.path.join(SCRATCH, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        kw.setdefault("max_accent_nodes", 2)
        return check_figure.check_svg(path, MAX_W, MAX_H, **kw)

    def assertFailsWith(self, errors, needle):
        self.assertTrue(any(needle in e for e in errors),
                        "expected a failure containing %r, got %r" % (needle, errors))

    def test_good_tiny_svg_passes(self):
        self.assertEqual(self.run_check("good.svg", good_svg(),
                                        require_terms=["host", "pdp"]), [])

    def test_good_svg_passes_cli(self):
        path = os.path.join(SCRATCH, "good_cli.svg")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(good_svg())
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_figure.py"),
                            path, "--max-width", "672", "--max-height", "288",
                            "--require-term", "Host"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_bad_svg_fails_cli_exit_1(self):
        path = os.path.join(SCRATCH, "bad_cli.svg")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(good_svg(text_attrs='font-size="8"'))
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_figure.py"),
                            path, "--max-width", "672", "--max-height", "288"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("font-size", r.stderr)

    # font size: boundary on both sides of 9.33 px
    def test_text_8px_fails(self):
        self.assertFailsWith(self.run_check("t8.svg", good_svg(text_attrs='font-size="8"')),
                             "font-size")

    def test_text_9_32px_fails(self):
        self.assertFailsWith(
            self.run_check("t932.svg", good_svg(text_attrs='font-size="9.32"')), "font-size")

    def test_text_9_33px_passes(self):
        self.assertEqual(self.run_check("t933.svg", good_svg(text_attrs='font-size="9.33px"')),
                         [])

    def test_font_size_inherited_from_group(self):
        svg = good_svg(text_attrs="", body_extra="").replace(
            '<g font-family="sans-serif">', '<g font-family="sans-serif" font-size="8">')
        self.assertFailsWith(self.run_check("inherit8.svg", svg), "font-size")
        svg_ok = svg.replace('font-size="8"', 'font-size="10"')
        self.assertEqual(self.run_check("inherit10.svg", svg_ok), [])

    def test_missing_font_size_fails(self):
        self.assertFailsWith(self.run_check("nofs.svg", good_svg(text_attrs="")), "font-size")

    # anchor inside viewBox, with and without group translate
    def test_text_outside_viewbox_fails(self):
        extra = '<text x="250" y="50" font-size="10">out</text>'
        self.assertFailsWith(self.run_check("out.svg", good_svg(body_extra=extra)),
                             "outside viewBox")

    def test_text_moved_outside_by_translate_fails(self):
        extra = '<g transform="translate(0,-60)"><text x="20" y="50" font-size="10">up</text></g>'
        self.assertFailsWith(self.run_check("out_tr.svg", good_svg(body_extra=extra)),
                             "outside viewBox")

    def test_text_on_viewbox_edge_passes(self):
        extra = '<text x="200" y="100" font-size="10" text-anchor="end">e</text>'
        self.assertEqual(self.run_check("edge.svg", good_svg(body_extra=extra)), [])

    # external references
    def test_external_image_fails(self):
        extra = '<image href="http://example.com/x.png" width="5" height="5"/>'
        self.assertFailsWith(self.run_check("img.svg", good_svg(body_extra=extra)),
                             "external reference")

    def test_external_xlink_image_fails(self):
        svg = good_svg(body_extra='<image xlink:href="https://e.com/x.png" '
                                  'width="5" height="5"/>').replace(
            '<svg ', '<svg xmlns:xlink="http://www.w3.org/1999/xlink" ', 1)
        self.assertFailsWith(self.run_check("ximg.svg", svg), "external reference")

    def test_relative_file_image_fails(self):
        extra = '<image href="logo.png" width="5" height="5"/>'
        self.assertFailsWith(self.run_check("relimg.svg", good_svg(body_extra=extra)),
                             "external reference")

    def test_import_fails(self):
        extra = '<style>@import "fonts.css";</style>'
        self.assertFailsWith(self.run_check("imp.svg", good_svg(body_extra=extra)),
                             "@import")

    def test_remote_url_fill_fails(self):
        extra = '<rect x="1" y="1" width="2" height="2" fill="url(other.svg#g)"/>'
        self.assertFailsWith(self.run_check("url.svg", good_svg(body_extra=extra)),
                             "external reference")

    def test_local_url_marker_passes(self):
        extra = ('<path d="M 10,70 H 90" stroke="#2d3142" fill="none" '
                 'marker-end="url(#ae)"/>')
        self.assertEqual(self.run_check("urlok.svg", good_svg(body_extra=extra)), [])

    # accent nodes: 2 ok, 3 fail
    def test_two_accent_nodes_pass(self):
        self.assertEqual(self.run_check("acc2.svg", good_svg(accents=2)), [])

    def test_third_accent_rect_fails(self):
        self.assertFailsWith(self.run_check("acc3.svg", good_svg(accents=3)), "accent")

    def test_accent_fill_only_hex_counts(self):
        extra = ('<rect x="150" y="40" width="5" height="5" fill="#BF4520"/>'
                 '<rect x="160" y="40" width="5" height="5" fill="#bf4520"/>')
        self.assertFailsWith(self.run_check("acchex.svg", good_svg(body_extra=extra)),
                             "accent")

    # required terms
    def test_missing_required_term_fails(self):
        self.assertFailsWith(self.run_check("term.svg", good_svg(),
                                            require_terms=["nonce"]), "nonce")

    def test_required_term_case_insensitive(self):
        self.assertEqual(self.run_check("termci.svg", good_svg(),
                                        require_terms=["HOST", "pdp"]), [])

    # size limits: both sides
    def test_width_673_fails(self):
        self.assertFailsWith(self.run_check("w673.svg", good_svg(width=673)), "width")

    def test_width_672_height_288_passes(self):
        self.assertEqual(self.run_check("wmax.svg", good_svg(width=672, height=288)), [])

    def test_height_289_fails(self):
        self.assertFailsWith(self.run_check("h289.svg", good_svg(height=289)), "height")

    # edges, fonts, background, overlap, nodes, empty input
    def test_no_dashed_edge_fails(self):
        svg = good_svg().replace(' stroke-dasharray="4,3"', "")
        self.assertFailsWith(self.run_check("nodash.svg", svg), "dashed")

    def test_no_solid_edge_fails(self):
        svg = good_svg().replace('<path d="M 10,60 H 90" stroke="#2d3142" fill="none"/>', "")
        self.assertFailsWith(self.run_check("nosolid.svg", svg), "solid")

    def test_named_font_fails(self):
        svg = good_svg().replace('font-family="sans-serif"', 'font-family="Helvetica"')
        self.assertFailsWith(self.run_check("helv.svg", svg), "sans-serif")

    def test_no_white_background_fails(self):
        svg = good_svg().replace('fill="#ffffff"', 'fill="#eeeeee"', 1)
        self.assertFailsWith(self.run_check("nobg.svg", svg), "white background")

    def test_overlapping_texts_fail(self):
        extra = '<text x="22" y="51" font-size="10">Host PDP</text>'
        self.assertFailsWith(self.run_check("ovl.svg", good_svg(body_extra=extra)),
                             "overlap")

    def test_adjacent_lines_do_not_overlap(self):
        extra = '<text x="20" y="62" font-size="10">next line</text>'
        self.assertEqual(self.run_check("adj.svg", good_svg(body_extra=extra)), [])

    def test_too_many_nodes_fails(self):
        extra = "".join('<rect x="%d" y="30" width="5" height="5" fill="#fff" '
                        'stroke="#2d3142"/>' % (10 * i) for i in range(10))
        self.assertFailsWith(self.run_check("nodes.svg", good_svg(body_extra=extra)),
                             "nodes")

    def test_empty_file_fails(self):
        self.assertFailsWith(self.run_check("empty.svg", ""), "parse error")

    def test_non_svg_root_fails(self):
        self.assertFailsWith(self.run_check("html.svg", "<html/>"), "not <svg>")

    def test_pdf_checks(self):
        p = os.path.join(SCRATCH, "two.pdf")
        with open(p, "wb") as fh:
            fh.write(b"%PDF-1.4\n<< /Type /Pages /Count 2 >>\n")
        self.assertTrue(check_figure.check_pdf(p))
        with open(p, "wb") as fh:
            fh.write(b"<html>/Count 1</html>")
        self.assertTrue(check_figure.check_pdf(p))
        with open(p, "wb") as fh:
            fh.write(b"%PDF-1.4\n<< /Type /Pages /Count 1 >>\n")
        self.assertEqual(check_figure.check_pdf(p), [])


class ArchFigureTests(unittest.TestCase):
    """FG1 acceptance criteria on the real figure."""

    def test_arch_svg_passes_all_checks(self):
        errors = check_figure.check_svg(SVG, MAX_W, MAX_H, max_accent_nodes=2,
                                        max_nodes=9, require_terms=TERMS)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_arch_pdf_one_page(self):
        self.assertEqual(check_figure.check_pdf(PDF, pages=1), [])

    def test_arch_html_exists_without_remote_refs(self):
        with open(os.path.join(FIG, "arch.html"), encoding="utf-8") as fh:
            html = fh.read()
        self.assertNotIn("@import", html)
        for bad in ("src=\"http", "href=\"http", "url(http"):
            self.assertNotIn(bad, html)


if __name__ == "__main__":
    unittest.main()
