"""ADR-050: paper-writing guide. Listed allowance for the snapshot tests (stdlib only).

The db07aa4 snapshot tests (test_ste_s2..s5) compare the sections with the text
before the STE rewrite. ADR-050 adds content on purpose: a teaser figure, the
layers/system/attacks figures moved into the body, one pointer sentence per moved
figure, the three narrative points, and the pgfplots styles of the one colour code.
`restore(name, text)` takes exactly this listed content out (or maps it back to the
old text) and fails when a listed item is missing, so a stale allowance fails and
any OTHER change still fails the comparison that follows.
"""

import re

# {section: [label of each figure float that ADR-050 adds to or moves into the section]}
NEW_FIGURES = {
    "intro": ["fig:teaser"],
    "background": ["fig:layers"],
    "design": ["fig:system"],
    "eval": ["fig:attacks"],
}

# {section: [exact source line]} pointer sentences: one per new body figure
POINTERS = {
    "intro": ["Figure~\\ref{fig:teaser} shows the idea of TMCP and the main results."],
    "background": ["Figure~\\ref{fig:layers} shows the protocol stack, what MCP lacks, "
                   "and where TMCP adds its layers."],
    "design": ["Figure~\\ref{fig:system} shows the parts of the system and the paths between them."],
    "eval": ["Figure~\\ref{fig:attacks} shows the outcome of each scenario in each tier."],
}

# {section: [exact source line]} the three narrative points (why it matters, why these
# experiments, what the results show)
NARRATIVE = {
    "intro": [
        "The problem matters because tools change in silence in real registries~\\cite{kraishan2026drift}, "
        "and MCP pins no tools, so a client cannot detect the change.",
    ],
    "eval": [
        "We run three experiments.",
        "The attack suite asks whether each tier stops each attack, and whether the anchor stops a split view.",
        "The per-message test asks what each tier costs for one message.",
        "The ledger test asks what the quorum costs against a transparency log.",
        "The result is that each tier stops the scenarios that its mechanisms cover.",
        "With at most $f$ faulty validators the ledger quorum blocks a split view, and the log only detects it.",
        "The result is that each tier adds microseconds to a message, and FULL adds more than LITE.",
        "The result is that the quorum costs more time than the log.",
        "This is the cost of the guarantee against a split view with at most $f$ faulty validators.",
    ],
}

# {section: [(new text, old text, exact count)]} pgfplots style arguments and legend
# placement of the one colour code (series macros take a style argument now)
PLOT_EDITS = {
    "eval": [
        ("\\newcommand{\\msgseries}[2]{%", "\\newcommand{\\msgseries}[1]{%", 1),
        ("\\newcommand{\\ledgerseries}[2]{%", "\\newcommand{\\ledgerseries}[1]{%", 1),
        ("\\edef\\tmp{\\noexpand\\addplot[#2] coordinates{\\sdata};}\\tmp}",
         "\\edef\\tmp{\\noexpand\\addplot+ coordinates{\\sdata};}\\tmp}", 2),
        ("at={(0.5,-0.3)}, anchor=north, legend columns=3}", "at={(0.03,0.97)}, anchor=north west}", 2),
        ("\\msgseries{0}{tier plain}", "\\msgseries{0}", 1),
        ("\\msgseries{3}{tier lite}", "\\msgseries{3}", 1),
        ("\\msgseries{6}{tier full}", "\\msgseries{6}", 1),
        ("\\ledgerseries{0}{sys ledger4}", "\\ledgerseries{0}", 1),
        ("\\ledgerseries{12}{sys ledger13}", "\\ledgerseries{12}", 1),
        ("\\ledgerseries{16}{sys translog}", "\\ledgerseries{16}", 1),
    ],
}

# main.tex: the sans font by file name and the colour code block, added once, in this order
MAIN_ADDED = [
    "\\setsansfont{texgyreheros-regular.otf}[BoldFont=texgyreheros-bold.otf,"
    "ItalicFont=texgyreheros-italic.otf,BoldItalicFont=texgyreheros-bolditalic.otf]\n",
    "% one colour code for the same condition in every figure\n"
    "\\definecolor{wlplain}{HTML}{8B97B3}\n"
    "\\definecolor{wllite}{HTML}{2E5AA8}\n"
    "\\definecolor{wlfull}{HTML}{BF4520}\n"
    "\\definecolor{wlledgerfour}{HTML}{BF4520}\n"
    "\\definecolor{wlledgerthirteen}{HTML}{E8A48B}\n"
    "\\definecolor{wllog}{HTML}{8B97B3}\n"
    "\\definecolor{wlblocked}{HTML}{2D3142}\n"
    "\\definecolor{wlflagged}{HTML}{8B97B3}\n"
    "\\definecolor{wldetected}{HTML}{D5DAE6}\n"
    "\\definecolor{wlpassed}{HTML}{EFB29C}\n"
    "\\pgfplotsset{\n"
    "  every axis/.append style={font=\\sffamily\\footnotesize},\n"
    "  tier plain/.style={color=wlplain, mark=square*, mark options={fill=wlplain}},\n"
    "  tier lite/.style={color=wllite, mark=*, mark options={fill=wllite}},\n"
    "  tier full/.style={color=wlfull, mark=triangle*, mark options={fill=wlfull}},\n"
    "  sys ledger4/.style={color=wlledgerfour, mark=*, mark options={fill=wlledgerfour}},\n"
    "  sys ledger13/.style={color=wlledgerthirteen, mark=square*, mark options={fill=wlledgerthirteen}},\n"
    "  sys translog/.style={color=wllog, mark=triangle*, mark options={fill=wllog}},\n"
    "  outcome blocked/.style={color=wlblocked, fill=wlblocked},\n"
    "  outcome flagged/.style={color=wlflagged, fill=wlflagged},\n"
    "  outcome passed/.style={color=wlpassed, fill=wlpassed},\n"
    "  outcome na/.style={color=black!30, fill=white},\n"
    "}\n",
]


def figure_re(label):
    """One figure/figure* float that ends with \\label{label}, without spanning another float."""
    return re.compile(
        r"\\begin\{(figure\*?)\}(?:(?!\\begin\{figure|\\end\{figure).)*?\\label\{"
        + re.escape(label) + r"\}\s*\\end\{\1\}\n?",
        re.S,
    )


def _drop_line(text, line, name):
    n = text.count(line + "\n")
    if n != 1:
        raise AssertionError(f"ADR-050 allowance: {name}: expected the line once, found {n}: {line!r}")
    return text.replace(line + "\n", "", 1)


def restore(name, text):
    """Section text with the listed ADR-050 content taken out. Fails on a missing item."""
    text = text.replace("\r\n", "\n")
    for label in NEW_FIGURES.get(name, []):
        rx = figure_re(label)
        hits = rx.findall(text)
        if len(hits) != 1:
            raise AssertionError(f"ADR-050 allowance: {name}: expected one float {label}, found {len(hits)}")
        text = rx.sub("", text, count=1)
    for line in POINTERS.get(name, []) + NARRATIVE.get(name, []):
        text = _drop_line(text, line, name)
    for new, old, count in PLOT_EDITS.get(name, []):
        n = text.count(new)
        if n != count:
            raise AssertionError(f"ADR-050 allowance: {name}: expected {count}x {new!r}, found {n}")
        text = text.replace(new, old)
    return text


def restore_main(text):
    """main.tex with the listed ADR-050 preamble lines taken out. Fails on a missing item."""
    text = text.replace("\r\n", "\n")
    for block in MAIN_ADDED:
        n = text.count(block)
        if n != 1:
            raise AssertionError(f"ADR-050 allowance: main.tex: expected the block once, found {n}: {block[:60]!r}")
        text = text.replace(block, "", 1)
    return text
