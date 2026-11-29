"""
Build report/KTLD_Report.docx from report/KTLD_Report.md.

The Markdown file is the single source of truth for the report; this script renders it to Word so
the two can never drift. It is the .docx counterpart of report/build_slides.py.

Supported Markdown (everything the report actually uses):
    #/##/###/####      title and three heading levels
    | a | b |          pipe tables with a |---| separator row
    - item             bullet list
    1. item            numbered list
    ---                horizontal rule
    **bold**  _italic_  `code`   inline, inside paragraphs, list items and table cells

A real Word TOC field is inserted after the title block and the document is flagged to update
fields on open, so the table of contents fills itself in when Word first renders the file.

Dependency: python-docx (report tooling only - the measurement tool itself stays on the standard
library plus pyyaml).

Run from repo root:  python report/build_report_docx.py
"""
from __future__ import annotations
import os
import re
import sys

try:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Mm, Pt, RGBColor
except ImportError:
    print("python-docx is required:  pip install python-docx")
    sys.exit(2)

SRC = os.path.join("report", "KTLD_Report.md")
OUT = os.path.join("report", "KTLD_Report.docx")

BODY_FONT = "Calibri"
HEAD_FONT = "Cambria"
CODE_FONT = "Consolas"
NAVY = RGBColor(0x1F, 0x38, 0x64)
BLUE = RGBColor(0x2E, 0x54, 0x96)
GREY = RGBColor(0x44, 0x44, 0x44)
HEADER_FILL = "D9E2F3"
TEXT_WIDTH_CM = 17.0          # A4 (21 cm) minus 2 cm margins each side

# bold first, then code, then italic; the italic patterns are guarded with word boundaries so
# identifiers such as not_detected and run_id are never mistaken for emphasis.
INLINE = re.compile(
    r"(\*\*[^*\n]+\*\*)"
    r"|(`[^`\n]+`)"
    r"|((?<![\w*])_[^_\n]+_(?![\w*]))"
    r"|((?<![\w*])\*[^*\n]+\*(?![\w*]))"
)


# --------------------------------------------------------------------------- styling
def setup_styles(doc: Document) -> None:
    for section in doc.sections:
        section.page_width, section.page_height = Mm(210), Mm(297)
        section.top_margin = section.bottom_margin = Cm(2)
        section.left_margin = section.right_margin = Cm(2)

    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15

    specs = [
        ("Title", HEAD_FONT, 22, True, NAVY, 0, 10),
        ("Heading 1", HEAD_FONT, 16, True, BLUE, 16, 6),
        ("Heading 2", HEAD_FONT, 13, True, BLUE, 12, 4),
        ("Heading 3", HEAD_FONT, 11.5, True, GREY, 10, 3),
    ]
    for name, font, size, bold, color, before, after in specs:
        st = doc.styles[name]
        st.font.name = font
        st.font.size = Pt(size)
        st.font.bold = bold
        st.font.color.rgb = color
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True
        # Word falls back to the theme font unless the east-asian slot is set too.
        st.element.rPr.rFonts.set(qn("w:eastAsia"), font)


def add_toc(doc: Document) -> None:
    """Insert a TOC field; Word fills it in when the document is opened."""
    p = doc.add_paragraph()
    run = p.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), r'TOC \o "1-3" \h \z \u')
    placeholder = OxmlElement("w:r")
    text = OxmlElement("w:t")
    text.text = "Right-click and choose 'Update Field' if the contents do not appear."
    placeholder.append(text)
    fld.append(placeholder)
    run._r.addnext(fld)


def update_fields_on_open(doc: Document) -> None:
    settings = doc.settings.element
    el = OxmlElement("w:updateFields")
    el.set(qn("w:val"), "true")
    settings.append(el)


def horizontal_rule(doc: Document) -> None:
    p = doc.add_paragraph()
    pPr = p._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:color"), "B4C6E7")
    borders.append(bottom)
    pPr.append(borders)


def shade(cell, hex_fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), hex_fill)
    cell._tc.get_or_add_tcPr().append(shd)


# --------------------------------------------------------------------------- inline text
def add_runs(paragraph, text: str) -> None:
    """Split a line into plain / bold / italic / code runs."""
    pos = 0
    for m in INLINE.finditer(text):
        if m.start() > pos:
            paragraph.add_run(text[pos:m.start()])
        token = m.group(0)
        if token.startswith("**"):
            paragraph.add_run(token[2:-2]).bold = True
        elif token.startswith("`"):
            r = paragraph.add_run(token[1:-1])
            r.font.name = CODE_FONT
            r.font.size = Pt(9.5)
        else:                                   # _italic_ or *italic*
            paragraph.add_run(token[1:-1]).italic = True
        pos = m.end()
    if pos < len(text):
        paragraph.add_run(text[pos:])


# --------------------------------------------------------------------------- tables
def split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def column_widths(rows: list[list[str]], ncols: int) -> list[Cm]:
    """Weight columns by their longest cell, clamped, then normalised to the text width."""
    longest = [1 for _ in range(ncols)]
    for row in rows:
        for i, cell in enumerate(row[:ncols]):
            longest[i] = max(longest[i], len(cell))
    weights = [min(max(w, 8), 60) for w in longest]
    total = sum(weights)
    return [Cm(TEXT_WIDTH_CM * w / total) for w in weights]


def add_table(doc: Document, header: list[str], rows: list[list[str]]) -> None:
    ncols = len(header)
    table = doc.add_table(rows=1, cols=ncols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False

    widths = column_widths([header] + rows, ncols)
    for i, cell in enumerate(table.rows[0].cells):
        cell.text = ""
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        add_runs(p, header[i])
        for run in p.runs:
            run.bold = True
            run.font.size = Pt(9.5)
        shade(cell, HEADER_FILL)

    for row in rows:
        cells = table.add_row().cells
        for i in range(ncols):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            add_runs(p, row[i] if i < len(row) else "")
            for run in p.runs:
                run.font.size = Pt(9.5)

    # Width must be set on every cell, not just the column, for Word to honour it.
    for r in table.rows:
        for i, cell in enumerate(r.cells):
            cell.width = widths[i]

    doc.add_paragraph().paragraph_format.space_after = Pt(2)


# --------------------------------------------------------------------------- main render
def render(md_lines: list[str], doc: Document) -> dict:
    stats = {"headings": 0, "tables": 0, "paragraphs": 0, "list_items": 0}
    i, n = 0, len(md_lines)
    toc_done = False

    while i < n:
        line = md_lines[i].rstrip("\n")
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # --- horizontal rule; the first one ends the title block, so the TOC goes there
        if re.fullmatch(r"-{3,}", stripped):
            horizontal_rule(doc)
            if not toc_done:
                doc.add_paragraph("Table of Contents", style="Heading 1")
                add_toc(doc)
                doc.add_page_break()
                toc_done = True
            i += 1
            continue

        # --- headings
        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            level, text = len(m.group(1)), m.group(2).strip()
            style = "Title" if level == 1 else f"Heading {level - 1}"
            p = doc.add_paragraph(style=style)
            add_runs(p, text)
            stats["headings"] += 1
            i += 1
            continue

        # --- table: a header row followed by a |---| separator
        if stripped.startswith("|") and i + 1 < n and re.match(r"^\|[\s:|-]+\|?$", md_lines[i + 1].strip()):
            header = split_row(stripped)
            i += 2
            rows = []
            while i < n and md_lines[i].strip().startswith("|"):
                rows.append(split_row(md_lines[i].strip()))
                i += 1
            add_table(doc, header, rows)
            stats["tables"] += 1
            continue

        # --- bullet list
        if re.match(r"^[-*]\s+", stripped):
            p = doc.add_paragraph(style="List Bullet")
            add_runs(p, re.sub(r"^[-*]\s+", "", stripped))
            stats["list_items"] += 1
            i += 1
            continue

        # --- numbered list
        if re.match(r"^\d+\.\s+", stripped):
            p = doc.add_paragraph(style="List Number")
            add_runs(p, re.sub(r"^\d+\.\s+", "", stripped))
            stats["list_items"] += 1
            i += 1
            continue

        # --- paragraph: join consecutive non-blank, non-structural lines
        buf = [stripped]
        i += 1
        while i < n:
            nxt = md_lines[i].strip()
            if (not nxt or nxt.startswith(("#", "|", "- ", "* "))
                    or re.match(r"^\d+\.\s+", nxt) or re.fullmatch(r"-{3,}", nxt)):
                break
            buf.append(nxt)
            i += 1
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_runs(p, " ".join(buf))
        stats["paragraphs"] += 1

    return stats


def main() -> int:
    if not os.path.exists(SRC):
        print(f"source not found: {SRC} (run from the repository root)")
        return 2

    with open(SRC, encoding="utf-8") as fh:
        md_lines = fh.readlines()

    doc = Document()
    setup_styles(doc)
    stats = render(md_lines, doc)
    update_fields_on_open(doc)
    doc.save(OUT)

    print(f"wrote {OUT}")
    print(f"  headings   {stats['headings']}")
    print(f"  tables     {stats['tables']}")
    print(f"  paragraphs {stats['paragraphs']}")
    print(f"  list items {stats['list_items']}")
    print("  TOC        field inserted; Word fills it in on open")
    return 0


if __name__ == "__main__":
    sys.exit(main())
