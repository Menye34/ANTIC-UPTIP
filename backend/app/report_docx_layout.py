"""Structured, editable UPTIP Word report layout."""

import re
from io import BytesIO
from pathlib import Path

from docx import Document
from docx.shared import Pt, Mm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.enum.section import WD_SECTION_START
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

NAVY = "17365D"
SLATE = "475569"
MUTED = "64748B"
BORDER = "DCE3EB"
LIGHT = "F4F7FA"
BODY = "1E293B"
WHITE = "FFFFFF"

SEVERITY_COLORS = {
    "Critical": "991B1B",
    "High": "DC2626",
    "Medium": "D97706",
    "Low": "2563EB",
    "Informational": "64748B",
    "Unclassified": "475569",
}

LOGO = Path(__file__).parent / "assets" / "uptip-official-logo.png"


def clean(value):
    return re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]",
        "",
        str(value),
    )


def write(paragraph, value, size=10, color=BODY, bold=False):
    run = paragraph.add_run(clean(value))
    run.font.name = "Arial"
    run.font.size = Pt(size)
    run.font.color.rgb = RGBColor.from_string(color)
    run.bold = bold
    return run


def shade(cell, color):
    properties = cell._tc.get_or_add_tcPr()
    element = OxmlElement("w:shd")
    element.set(qn("w:fill"), color)
    properties.append(element)


def paragraph_shade(paragraph, color):
    properties = paragraph._p.get_or_add_pPr()
    element = OxmlElement("w:shd")
    element.set(qn("w:fill"), color)
    properties.append(element)


def rule(paragraph):
    properties = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "8")
    bottom.set(qn("w:space"), "4")
    bottom.set(qn("w:color"), NAVY)
    borders.append(bottom)
    properties.append(borders)


def field(paragraph, instruction, placeholder=""):
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    begin.set(qn("w:dirty"), "true")
    run._r.append(begin)

    code = OxmlElement("w:instrText")
    code.set(qn("xml:space"), "preserve")
    code.text = instruction
    paragraph.add_run()._r.append(code)

    separator = OxmlElement("w:fldChar")
    separator.set(qn("w:fldCharType"), "separate")
    paragraph.add_run()._r.append(separator)

    if placeholder:
        paragraph.add_run(placeholder)

    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    paragraph.add_run()._r.append(end)


def configure_styles(document):
    normal = document.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = Pt(10)
    normal.font.color.rgb = RGBColor.from_string(BODY)
    normal.paragraph_format.space_after = Pt(7)
    normal.paragraph_format.line_spacing = 1.35

    for level in range(1, 10):
        style = document.styles[f"Heading {level}"]
        style.font.name = "Arial"
        style.font.size = Pt(19 if level == 1 else 13 if level == 2 else 11)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(NAVY)
        style.paragraph_format.space_before = Pt(14)
        style.paragraph_format.space_after = Pt(8)
        style.paragraph_format.keep_with_next = True


def configure_page(section):
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.left_margin = Pt(48)
    section.right_margin = Pt(48)
    section.top_margin = Pt(72)
    section.bottom_margin = Pt(60)
    section.header_distance = Pt(24)
    section.footer_distance = Pt(24)


def spacer(document, height):
    paragraph = document.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(height)
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.line_spacing = Pt(1)


def cover(document, content):
    paragraph = document.add_paragraph()
    paragraph.add_run().add_picture(str(LOGO), width=Pt(42))
    write(paragraph, "  UPTIP", 26, NAVY, True)

    write(
        document.add_paragraph(),
        "Unified Penetration Testing Intelligent Platform",
        11, SLATE,
    )

    rule(document.add_paragraph())
    spacer(document, 70)

    write(document.add_paragraph(), "SECURITY ASSESSMENT", 12, MUTED, True)
    write(document.add_paragraph(), content.title, 30, NAVY, True)
    write(document.add_paragraph(), content.assessment_name, 18, SLATE)

    spacer(document, 30)

    for label, value in (
        ("Assessment reference", content.assessment_reference),
        ("Prepared by", content.prepared_by),
        ("Report date", content.report_date),
    ):
        paragraph = document.add_paragraph()
        write(paragraph, label + ": ", 10, MUTED, True)
        write(paragraph, value or "—", 11, BODY)

    spacer(document, 35)

    write(
        document.add_paragraph(),
        content.confidentiality,
        12, "991B1B", True,
    )
    write(
        document.add_paragraph(),
        "For authorized recipients only.",
        10, SLATE,
    )

    spacer(document, 35)
    rule(document.add_paragraph())
    write(document.add_paragraph(), "ANTIC", 16, NAVY, True)
    write(
        document.add_paragraph(),
        "National Agency for Information and Communication Technologies",
        10, SLATE,
    )


def configure_header_footer(section, content):
    section.header.is_linked_to_previous = False
    section.footer.is_linked_to_previous = False

    header = section.header.paragraphs[0]
    header.paragraph_format.tab_stops.add_tab_stop(
        Mm(176), WD_TAB_ALIGNMENT.RIGHT
    )
    header.add_run().add_picture(str(LOGO), width=Pt(22))
    write(header, "  UPTIP", 12, NAVY, True)
    write(header, "\t" + content.title, 9, SLATE)
    rule(header)

    footer = section.footer.paragraphs[0]
    footer.paragraph_format.tab_stops.add_tab_stop(
        Mm(176), WD_TAB_ALIGNMENT.RIGHT
    )
    write(
        footer,
        f"{content.confidentiality} | {content.assessment_reference}",
        8, MUTED,
    )
    write(footer, "\tPage ", 8, MUTED)
    field(footer, " PAGE ", "1")


def new_table(document, columns):
    table = document.add_table(rows=0, cols=columns)
    table.style = "Table Grid"
    table.autofit = False

    for column in table.columns:
        column.width = Pt(499 / columns)

    properties = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")

    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        border = OxmlElement(f"w:{edge}")
        border.set(qn("w:val"), "single")
        border.set(qn("w:sz"), "4")
        border.set(qn("w:color"), BORDER)
        borders.append(border)

    properties.append(borders)
    return table


def fill_cell(cell, value, color=BODY, bold=False, size=9):
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_before = Pt(5)
    paragraph.paragraph_format.space_after = Pt(5)
    write(paragraph, value, size, color, bold)


def report_table(document, data):
    headers = tuple(data.headers)
    if not headers:
        raise ValueError("Report table has no headers")

    if any(len(row) != len(headers) for row in data.rows):
        raise ValueError("Invalid report table row")

    if data.caption:
        paragraph = document.add_paragraph()
        paragraph.paragraph_format.keep_with_next = True
        write(paragraph, data.caption, 13, NAVY, True)

    table = new_table(document, len(headers))
    header = table.add_row()

    repeat = OxmlElement("w:tblHeader")
    header._tr.get_or_add_trPr().append(repeat)

    for cell, label in zip(header.cells, headers):
        shade(cell, NAVY)
        fill_cell(cell, label, WHITE, True)

    if not data.rows:
        row = table.add_row()
        cell = row.cells[0]
        if len(headers) > 1:
            cell = cell.merge(row.cells[-1])
        fill_cell(cell, "No records available", MUTED)

    for index, values in enumerate(data.rows):
        row = table.add_row()
        for cell, value in zip(row.cells, values):
            shade(cell, WHITE if index % 2 == 0 else LIGHT)
            color = SEVERITY_COLORS.get(str(value).strip().title(), BODY)
            fill_cell(cell, value, color, color != BODY)

    spacer(document, 8)


def statistics_cards(document, statistics):
    for offset in range(0, len(statistics), 3):
        items = statistics[offset:offset + 3]
        table = new_table(document, 3)
        row = table.add_row()

        for cell, item in zip(row.cells, items):
            shade(cell, LIGHT)
            paragraph = cell.paragraphs[0]
            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
            write(paragraph, item.label, 9, SLATE)

            paragraph = cell.add_paragraph()
            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
            write(paragraph, item.value, 24, NAVY, True)

        spacer(document, 8)


def severity_chart(document, statistics):
    counts = dict.fromkeys(SEVERITY_COLORS, 0)
    seen = set()

    for item in statistics:
        label = item.label.strip().title()
        if label not in counts or label in seen or item.value < 0:
            raise ValueError("Invalid severity statistics")
        seen.add(label)
        counts[label] = item.value

    maximum = max(1, *counts.values())
    table = new_table(document, 3)

    widths = (80, 369, 50)
    for column, width in zip(table.columns, widths):
        column.width = Pt(width)

    for label, count in counts.items():
        row = table.add_row()

        for cell, width in zip(row.cells, widths):
            cell.width = Pt(width)

        fill_cell(row.cells[0], label, SEVERITY_COLORS[label], True)

        # Editable shaded Word cells represent the horizontal bar.
        bar = row.cells[1].add_table(rows=1, cols=20)
        bar.autofit = False
        active = max(1, round(count / maximum * 20)) if count else 0

        for index, cell in enumerate(bar.rows[0].cells):
            cell.width = Pt(17)
            shade(cell, SEVERITY_COLORS[label] if index < active else LIGHT)
            paragraph = cell.paragraphs[0]
            paragraph.paragraph_format.space_after = Pt(0)
            paragraph.paragraph_format.line_spacing = Pt(10)

        fill_cell(row.cells[2], count, NAVY, True)

    write(
        document.add_paragraph(),
        f"Total findings: {sum(counts.values())}",
        10, NAVY, True,
    )


def finding_metadata(document, data):
    preferred = (
        "severity", "verification", "verification status",
        "detection source", "source test", "affected endpoint",
    )

    if any(len(row) != 2 for row in data.rows):
        raise ValueError("Invalid finding metadata")

    rows = sorted(
        data.rows,
        key=lambda row: (
            preferred.index(row[0].strip().lower())
            if row[0].strip().lower() in preferred
            else len(preferred)
        ),
    )

    table = new_table(document, 2)
    pending = None

    def populate(cell, label, value):
        shade(cell, WHITE)
        write(cell.paragraphs[0], label, 9, MUTED)
        paragraph = cell.add_paragraph()
        color = SEVERITY_COLORS.get(str(value).strip().title(), BODY)
        write(paragraph, value, 10, color, True)

    for label, value in rows:
        if label.strip().lower() == "affected endpoint":
            pending = None
            row = table.add_row()
            populate(row.cells[0].merge(row.cells[1]), label, value)
        elif pending is None:
            row = table.add_row()
            populate(row.cells[0], label, value)
            pending = row.cells[1]
        else:
            populate(pending, label, value)
            pending = None

    spacer(document, 8)


def render_section(document, section, depth=1, number=""):
    title = clean(section.title)
    is_finding = bool(re.match(r"^F-\d+\b", title))

    numbered_title = f"{number}. {title}" if number else title

    heading = document.add_heading(
        numbered_title,
        level=min(depth, 9),
    )

    if is_finding:
        paragraph_shade(heading, LIGHT)

    for paragraph in section.paragraphs:
        document.add_paragraph(clean(paragraph))

    if section.statistics:
        if title.strip().lower() == "severity distribution":
            severity_chart(document, section.statistics)
        else:
            statistics_cards(document, section.statistics)

    for data in section.tables:
        headers = tuple(str(h).strip().lower() for h in data.headers)

        if is_finding and headers in (
            ("finding information", "details"),
            ("field", "value"),
        ):
            finding_metadata(document, data)
        else:
            report_table(document, data)

    for index, child in enumerate(section.subsections, 1):
        child_number = ""

        if number and child.title in (
            "Findings Overview",
            "Detailed Findings",
        ):
            child_number = f"{number}.{index}"

        render_section(document, child, depth + 1, child_number)


def render_docx_document(content):
    if not LOGO.is_file():
        raise FileNotFoundError("Official UPTIP PNG logo is missing")

    document = Document()
    document.core_properties.title = clean(content.title)
    document.core_properties.author = "ANTIC — UPTIP"

    configure_styles(document)
    configure_page(document.sections[0])

    cover(document, content)

    section = document.add_section(WD_SECTION_START.NEW_PAGE)
    configure_page(section)
    configure_header_footer(section, content)

    if content.include_contents:
        write(document.add_paragraph(), "Table of Contents", 19, NAVY, True)

        paragraph = document.add_paragraph()
        field(
            paragraph,
            r' TOC \o "1-2" \h \z \u ',
            "Update this table in Word to display section page numbers.",
        )

        settings = document.settings.element
        update = settings.find(qn("w:updateFields"))

        if update is None:
            update = OxmlElement("w:updateFields")
            settings.append(update)

        update.set(qn("w:val"), "true")
        document.add_page_break()

    for index, report_section in enumerate(content.sections, 1):
        render_section(document, report_section, number=str(index))

    output = BytesIO()
    document.save(output)
    return output.getvalue()
