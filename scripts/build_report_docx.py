"""Convert docs/technical_report.md into docs/technical_report.docx.

Run:  python scripts/build_report_docx.py
Needs (only for this script, not for the application):  pip install python-docx pillow

Supports the Markdown used by the report: headings, paragraphs, bullet and
numbered lists, tables, block quotes, fenced code blocks, images, **bold**,
*italic*, `code` and [links](url). Mermaid diagrams are skipped because Word
cannot draw them; the report also contains the same workflow as a text diagram.
Placeholders written as `[like this]` are highlighted yellow so they are not missed.
"""

from __future__ import annotations

import math
import re
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageChops
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_COLOR_INDEX
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "technical_report.md"
OUT = ROOT / "docs" / "technical_report.docx"

NAVY = RGBColor(0x0B, 0x2A, 0x4A)
TEAL = RGBColor(0x0E, 0x74, 0x90)
GREY = RGBColor(0x47, 0x55, 0x69)
BODY_FONT = "Calibri"
CODE_FONT = "Consolas"
TEXT_WIDTH_CM = 16.0
MAX_IMAGE_HEIGHT_CM = 21.0
TMP_DIR = Path(tempfile.mkdtemp(prefix="report_img_"))

INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*\s][^*]*?\*|\[[^\]]+\]\([^)]+\))")


# ----------------------------------------------------------------- helpers
def set_style_font(style, name: str, size: float, bold: bool | None = None, color: RGBColor | None = None):
    style.font.name = name
    style.font.size = Pt(size)
    if bold is not None:
        style.font.bold = bold
    if color is not None:
        style.font.color.rgb = color
    rfonts = style.element.get_or_add_rPr().get_or_add_rFonts()
    for attr in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
        if rfonts.get(qn(f"w:{attr}")) is not None:
            del rfonts.attrib[qn(f"w:{attr}")]
    rfonts.set(qn("w:eastAsia"), name)


def shade(element_pr, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    element_pr.append(shd)


def add_runs(par, text: str, size: float | None = None, bold: bool = False, color: RGBColor | None = None) -> None:
    """Add text to a paragraph, interpreting the inline Markdown subset."""
    for part in INLINE.split(text):
        if not part:
            continue
        run_bold, run_italic, code, highlight = bold, False, False, False
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            part, run_bold = part[2:-2], True
        elif part.startswith("`") and part.endswith("`"):
            part, code = part[1:-1], True
            highlight = part.startswith("[") and part.endswith("]")
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            part, run_italic = part[1:-1], True
        elif part.startswith("[") and "](" in part:
            label, _, url = part[1:-1].partition("](")
            part = label if label == url else f"{label} ({url})"
        run = par.add_run(part)
        run.bold = run_bold
        run.italic = run_italic
        if code:
            run.font.name = CODE_FONT
            run.element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), CODE_FONT)
            run.font.size = Pt((size or 11) - 1.5)
            if not highlight:
                shade(run.element.get_or_add_rPr(), "EEF2F7")
        elif size:
            run.font.size = Pt(size)
        if highlight:
            run.font.highlight_color = WD_COLOR_INDEX.YELLOW
        if color is not None and not code:
            run.font.color.rgb = color


def add_page_number_footer(section) -> None:
    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = footer.add_run("Page ")
    run.font.size = Pt(9)
    run.font.color.rgb = GREY
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    inner = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    sz = OxmlElement("w:sz")
    sz.set(qn("w:val"), "18")
    rpr.append(sz)
    inner.append(rpr)
    text = OxmlElement("w:t")
    text.text = "1"
    inner.append(text)
    fld.append(inner)
    footer._p.append(fld)


def column_widths_cm(rows: list[list[str]], ncols: int) -> list[float]:
    """Give each column a share of the text width based on its longest cell (clamped)."""
    plain = lambda s: re.sub(r"[*`]", "", s)  # noqa: E731
    weights = []
    for c in range(ncols):
        longest = max((len(plain(r[c])) for r in rows if c < len(r)), default=4)
        weights.append(min(max(longest, 10), 42) ** 0.85)
    total = sum(weights)
    widths = [max(TEXT_WIDTH_CM * w / total, 2.2) for w in weights]
    scale = TEXT_WIDTH_CM / sum(widths)  # keep the table inside the text width
    return [w * scale for w in widths]


def add_table(doc, rows: list[list[str]]) -> None:
    ncols = max(len(r) for r in rows)
    # a table whose header row is empty (the cover-page key/value table) has no header styling
    has_header = any(cell.strip() for cell in rows[0])
    if not has_header:
        rows = rows[1:]
    table = doc.add_table(rows=len(rows), cols=ncols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    widths = column_widths_cm(rows, ncols)
    small = 9 if ncols >= 4 else 10
    for c, width in enumerate(widths):  # the grid widths are what LibreOffice/Word lay out from
        table.columns[c].width = Cm(width)
    for r, row in enumerate(rows):
        is_head = has_header and r == 0
        for c in range(ncols):
            cell = table.cell(r, c)
            cell.width = Cm(widths[c])
            cell.text = ""
            par = cell.paragraphs[0]
            par.paragraph_format.space_after = Pt(1)
            par.paragraph_format.space_before = Pt(1)
            add_runs(par, row[c] if c < len(row) else "", size=small,
                     bold=is_head or (not has_header and c == 0),
                     color=RGBColor(255, 255, 255) if is_head else None)
            if is_head:
                shade(cell._tc.get_or_add_tcPr(), "0B2A4A")
            elif not has_header and c == 0:
                shade(cell._tc.get_or_add_tcPr(), "E2E8F0")
            elif r % 2 == 0:
                shade(cell._tc.get_or_add_tcPr(), "F1F5F9")
    # repeat header row on each page
    if has_header:
        trpr = table.rows[0]._tr.get_or_add_trPr()
        header = OxmlElement("w:tblHeader")
        header.set(qn("w:val"), "true")
        trpr.append(header)
    for row in table.rows:
        cant = OxmlElement("w:cantSplit")
        row._tr.get_or_add_trPr().append(cant)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_code(doc, lines: list[str]) -> None:
    par = doc.add_paragraph()
    par.paragraph_format.space_before = Pt(4)
    par.paragraph_format.space_after = Pt(8)
    par.paragraph_format.left_indent = Cm(0.2)
    shade(par._p.get_or_add_pPr(), "F1F5F9")
    run = par.add_run("\n".join(lines))
    run.font.name = CODE_FONT
    run.element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), CODE_FONT)
    run.font.size = Pt(7.5)


def add_quote(doc, text: str) -> None:
    par = doc.add_paragraph()
    par.paragraph_format.left_indent = Cm(0.5)
    par.paragraph_format.space_after = Pt(8)
    ppr = par._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    left = OxmlElement("w:left")
    for key, val in (("val", "single"), ("sz", "18"), ("space", "8"), ("color", "0E7490")):
        left.set(qn(f"w:{key}"), val)
    borders.append(left)
    ppr.append(borders)
    shade(ppr, "ECFEFF")
    add_runs(par, text, size=10.5, color=NAVY)


def add_image(doc, alt: str, rel_path: str) -> None:
    path = (SRC.parent / rel_path).resolve()
    if not path.exists():
        add_runs(doc.add_paragraph(), f"[missing image: {rel_path}]")
        return
    # Trim the empty dark area at the bottom of a screenshot, then cut tall pages into
    # pieces so each piece can use the full text width and stay readable.
    img = Image.open(path).convert("RGB")
    background = img.getpixel((img.width - 1, img.height - 1))
    bbox = ImageChops.difference(img, Image.new("RGB", img.size, background)).getbbox()
    if bbox:
        img = img.crop((0, 0, img.width, min(img.height, bbox[3] + 30)))
    pieces = max(1, math.ceil(img.height / (1.15 * img.width)))
    step = math.ceil(img.height / pieces)
    for n in range(pieces):
        piece = img.crop((0, n * step, img.width, min(img.height, (n + 1) * step)))
        tmp = TMP_DIR / f"{path.stem}_{n}.png"
        piece.save(tmp)
        par = doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.space_after = Pt(2)
        par.paragraph_format.keep_with_next = n < pieces - 1
        width_cm = min(TEXT_WIDTH_CM, MAX_IMAGE_HEIGHT_CM * piece.width / piece.height)
        par.add_run().add_picture(str(tmp), width=Cm(width_cm))
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(10)
    add_runs(cap, f"Figure: {alt}", size=9, color=GREY)


def add_list_item(doc, text: str, number: str | None) -> None:
    if number is None:
        par = doc.add_paragraph(style="List Bullet")
    else:
        par = doc.add_paragraph()
        par.paragraph_format.left_indent = Cm(0.9)
        par.paragraph_format.first_line_indent = Cm(-0.6)
        par.paragraph_format.tab_stops.add_tab_stop(Cm(0.9))
        par.add_run(f"{number}.\t")
    par.paragraph_format.space_after = Pt(3)
    add_runs(par, text)


# ------------------------------------------------------------- main build
def build() -> None:
    lines = SRC.read_text(encoding="utf-8").splitlines()
    h1_titles = [ln[2:].strip() for ln in lines if ln.startswith("# ")]

    doc = Document()
    doc.core_properties.title = "SSH Authentication Log Brute-Force Detector - Technical Report"
    doc.core_properties.author = ""
    doc.core_properties.subject = "CyberOps Project 6"

    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(2.5)
    sec.top_margin, sec.bottom_margin = Cm(2.3), Cm(2.2)
    add_page_number_footer(sec)
    hp = sec.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("SSH Brute-Force Detector  |  CyberOps Project 6  |  Technical Report")
    hr.font.size, hr.font.color.rgb = Pt(9), GREY

    styles = doc.styles
    set_style_font(styles["Normal"], BODY_FONT, 11)
    styles["Normal"].paragraph_format.space_after = Pt(6)
    styles["Normal"].paragraph_format.line_spacing = 1.1
    set_style_font(styles["Heading 1"], BODY_FONT, 20, True, NAVY)
    set_style_font(styles["Heading 2"], BODY_FONT, 14, True, TEAL)
    set_style_font(styles["Heading 3"], BODY_FONT, 12, True, NAVY)
    for name, before, after in (("Heading 1", 0, 10), ("Heading 2", 14, 5), ("Heading 3", 10, 4)):
        pf = styles[name].paragraph_format
        pf.space_before, pf.space_after, pf.keep_with_next = Pt(before), Pt(after), True
    set_style_font(styles["List Bullet"], BODY_FONT, 11)

    # title block
    t = doc.add_paragraph()
    t.paragraph_format.space_before = Pt(36)
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run("Technical Report")
    r.font.size, r.font.bold, r.font.color.rgb = Pt(34), True, NAVY
    s = doc.add_paragraph()
    s.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = s.add_run("SSH Authentication Log Brute-Force Detector")
    r.font.size, r.font.color.rgb = Pt(18), TEAL
    s2 = doc.add_paragraph()
    s2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = s2.add_run("with an Intelligent Multi-Pattern Attack Detection Engine")
    r.font.size, r.font.color.rgb = Pt(13), GREY
    s3 = doc.add_paragraph()
    s3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = s3.add_run("CyberOps  |  Project 6  |  University of East London - European Universities in Egypt")
    r.font.size, r.font.color.rgb = Pt(11), GREY
    doc.add_paragraph()

    first_h1 = True
    i = 0
    para: list[str] = []

    def flush_para() -> None:
        if para:
            p = doc.add_paragraph()
            add_runs(p, " ".join(x.strip() for x in para))
            para.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            flush_para()
            lang = stripped[3:].strip()
            block = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            if lang != "mermaid":
                add_code(doc, block)
            i += 1
            continue

        if not stripped:
            flush_para()
            i += 1
            continue

        if stripped == "---":
            flush_para()
            i += 1
            continue

        m = re.match(r"^(#{1,3})\s+(.*)$", line)
        if m:
            flush_para()
            level, text = len(m.group(1)), m.group(2).strip()
            if level == 1:
                if not first_h1:
                    doc.add_page_break()
                first_h1 = False
            doc.add_heading(text, level=level)
            if level == 1 and text.startswith("1. "):
                pending_contents = True
            i += 1
            # after the cover table (first block following "1. Cover Page") add contents later
            continue

        if stripped.startswith("|"):
            flush_para()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            add_table(doc, rows)
            continue

        if stripped.startswith(">"):
            flush_para()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            add_quote(doc, " ".join(q for q in quote if q))
            if h1_titles and quote and "Placeholders in" in quote[0]:
                # contents list directly under the cover-page note
                c = doc.add_paragraph()
                c.paragraph_format.space_before = Pt(10)
                cr = c.add_run("Contents")
                cr.bold, cr.font.size, cr.font.color.rgb = True, Pt(13), NAVY
                for title in h1_titles:
                    cp = doc.add_paragraph()
                    cp.paragraph_format.space_after = Pt(0)
                    cp.paragraph_format.line_spacing = 1.0
                    cp.paragraph_format.left_indent = Cm(0.4)
                    add_runs(cp, title, size=10)
            continue

        im = re.match(r"^!\[(.*?)\]\((.*?)\)$", stripped)
        if im:
            flush_para()
            add_image(doc, im.group(1), im.group(2))
            i += 1
            continue

        lm = re.match(r"^(\s*)(?:(\d+)\.|[-*])\s+(.*)$", line)
        if lm:
            flush_para()
            number, text = lm.group(2), lm.group(3)
            i += 1
            while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() \
                    and not re.match(r"^\s*(?:\d+\.|[-*])\s", lines[i]):
                text += " " + lines[i].strip()
                i += 1
            add_list_item(doc, text, number)
            continue

        para.append(line)
        i += 1
    flush_para()

    doc.save(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    sys.exit(build())
