"""Shared visual design for UPTIP PDF reports."""

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4

NAVY = colors.HexColor("#17365D")
SLATE = colors.HexColor("#475569")
MUTED = colors.HexColor("#64748B")
BORDER = colors.HexColor("#DCE3EB")
LIGHT = colors.HexColor("#F4F7FA")
WHITE = colors.white
BLACK = colors.HexColor("#1E293B")

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#991B1B"),
    "High": colors.HexColor("#DC2626"),
    "Medium": colors.HexColor("#D97706"),
    "Low": colors.HexColor("#2563EB"),
    "Informational": colors.HexColor("#64748B"),
    "Unclassified": colors.HexColor("#475569"),
}

PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 48


def report_styles():
    return {
        "brand": ParagraphStyle(
            "UPTIPBrand",
            fontName="Helvetica-Bold",
            fontSize=26,
            leading=30,
            textColor=NAVY,
        ),
        "cover_title": ParagraphStyle(
            "UPTIPCoverTitle",
            fontName="Helvetica-Bold",
            fontSize=30,
            leading=36,
            textColor=NAVY,
            spaceAfter=16,
        ),
        "cover_subtitle": ParagraphStyle(
            "UPTIPCoverSubtitle",
            fontName="Helvetica",
            fontSize=18,
            leading=24,
            textColor=SLATE,
        ),
        "heading": ParagraphStyle(
            "UPTIPHeading",
            fontName="Helvetica-Bold",
            fontSize=19,
            leading=25,
            textColor=NAVY,
            spaceBefore=18,
            spaceAfter=12,
            keepWithNext=True,
        ),
        "subheading": ParagraphStyle(
            "UPTIPSubheading",
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=18,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=8,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "UPTIPBody",
            fontName="Helvetica",
            fontSize=10,
            leading=15,
            textColor=BLACK,
            alignment=TA_LEFT,
            spaceAfter=8,
        ),
        "caption": ParagraphStyle(
            "UPTIPCaption",
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=MUTED,
            spaceAfter=6,
        ),
        "table_header": ParagraphStyle(
            "UPTIPTableHeader",
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12,
            textColor=WHITE,
        ),
        "table_cell": ParagraphStyle(
            "UPTIPTableCell",
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=BLACK,
        ),
        "confidential": ParagraphStyle(
            "UPTIPConfidential",
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=17,
            textColor=SEVERITY_COLORS["Critical"],
            alignment=TA_CENTER,
        ),
    }


def build_cover_page(content, styles):
    """Build the approved UPTIP report cover page."""

    from pathlib import Path
    from xml.sax.saxutils import escape
    from reportlab.platypus import (
        Paragraph,
        Spacer,
        Table,
        TableStyle,
        HRFlowable,
        PageBreak,
    )
    from svglib.svglib import svg2rlg

    def paragraph(value, style):
        return Paragraph(
            escape(str(value)),
            styles[style],
        )

    logo_path = (
        Path(__file__).resolve().parent / "assets" / "uptip-official-logo.svg"
    )

    if not logo_path.is_file():
        raise FileNotFoundError(
            "Approved UPTIP logo asset not found"
        )

    logo = svg2rlg(str(logo_path))

    if logo is None or not logo.width or not logo.height:
        raise ValueError("Unable to render UPTIP logo")

    scale = min(42 / logo.width, 42 / logo.height)
    logo.scale(scale, scale)
    logo.width *= scale
    logo.height *= scale

    brand = Table(
        [[logo, paragraph("UPTIP", "brand")]],
        colWidths=[54, 400],
        hAlign="LEFT",
    )

    brand.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ]))

    story = [
        brand,
        Spacer(1, 8),
        paragraph(
            "Unified Penetration Testing Intelligent Platform",
            "caption",
        ),
        HRFlowable(
            width="100%",
            thickness=2,
            color=NAVY,
        ),
        Spacer(1, 85),
        paragraph("SECURITY ASSESSMENT", "caption"),
        paragraph(content.title, "cover_title"),
        paragraph(
            content.assessment_name,
            "cover_subtitle",
        ),
        Spacer(1, 36),
    ]

    metadata = Table(
        [
            [
                paragraph("Assessment reference", "caption"),
                paragraph(
                    content.assessment_reference, "body"
                ),
            ],
            [
                paragraph("Prepared by", "caption"),
                paragraph(content.prepared_by, "body"),
            ],
            [
                paragraph("Report date", "caption"),
                paragraph(content.report_date, "body"),
            ],
        ],
        colWidths=[150, PAGE_WIDTH - 2 * MARGIN - 162],
        hAlign="LEFT",
    )

    metadata.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))

    story.extend([
        metadata,
        Spacer(1, 45),
        paragraph(
            content.confidentiality,
            "confidential",
        ),
        Paragraph(
            "For authorized recipients only",
            ParagraphStyle(
                "CoverConfidentialCaption",
                parent=styles["caption"],
                alignment=TA_CENTER,
            ),
        ),
        Spacer(1, 45),
        HRFlowable(
            width="100%",
            thickness=1,
            color=NAVY,
        ),
        Spacer(1, 10),
        paragraph("ANTIC", "subheading"),
        paragraph(
            "National Agency for Information "
            "and Communication Technologies",
            "caption",
        ),
        PageBreak(),
    ])

    return story


def draw_report_page(canvas, document, content):
    """Draw consistent branding on internal report pages."""

    if document.page == 1:
        return

    from pathlib import Path
    from svglib.svglib import svg2rlg
    from reportlab.graphics import renderPDF

    canvas.saveState()

    logo_path = (
        Path(__file__).resolve().parent
        / "assets"
        / "uptip-official-logo.svg"
    )

    logo = svg2rlg(str(logo_path))

    if logo is None or not logo.width or not logo.height:
        raise ValueError("Official UPTIP logo unavailable")

    scale = 22 / max(logo.width, logo.height)
    logo.scale(scale, scale)

    header_y = PAGE_HEIGHT - 39

    renderPDF.draw(
        logo, canvas, MARGIN, header_y - 5
    )

    canvas.setFillColor(NAVY)
    canvas.setFont("Helvetica-Bold", 12)
    canvas.drawString(
        MARGIN + 30, header_y, "UPTIP"
    )

    canvas.setFillColor(SLATE)
    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(
        PAGE_WIDTH - MARGIN,
        header_y,
        content.title,
    )

    canvas.setStrokeColor(NAVY)
    canvas.setLineWidth(1)
    canvas.line(
        MARGIN,
        PAGE_HEIGHT - 53,
        PAGE_WIDTH - MARGIN,
        PAGE_HEIGHT - 53,
    )

    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.7)
    canvas.line(
        MARGIN, 43, PAGE_WIDTH - MARGIN, 43
    )

    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(colors.HexColor("#991B1B"))
    canvas.drawString(MARGIN, 29, "CONFIDENTIAL")

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawCentredString(
        PAGE_WIDTH / 2,
        29,
        content.assessment_reference,
    )

    canvas.drawRightString(
        PAGE_WIDTH - MARGIN,
        29,
        f"Page {document.page}",
    )

    canvas.restoreState()


from reportlab.platypus import BaseDocTemplate
from reportlab.platypus.tableofcontents import TableOfContents


class ReportPDFDocument(BaseDocTemplate):
    """Track report headings for automatic contents generation."""

    def beforeDocument(self):
        super().beforeDocument()
        self._heading_index = 0

    def afterFlowable(self, flowable):
        from reportlab.platypus import Paragraph

        if not isinstance(flowable, Paragraph):
            return

        level = getattr(flowable, "_toc_level", None)

        if level is None:
            return

        self._heading_index += 1
        title = flowable.getPlainText()
        bookmark = f"report-section-{self._heading_index}"

        self.canv.bookmarkPage(bookmark)

        self.notify(
            "TOCEntry",
            (level, title, self.page, bookmark),
        )


def build_table_of_contents(styles):
    """Construct the styled, dynamic table of contents."""

    from reportlab.platypus import (
        Paragraph,
        Spacer,
        PageBreak,
    )

    toc = TableOfContents()
    toc.dotsMinLevel = 0

    toc.levelStyles = [
        ParagraphStyle(
            name="TOCLevel0",
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=18,
            textColor=NAVY,
            leftIndent=0,
            firstLineIndent=0,
            rightIndent=24,
            spaceBefore=12,
        ),
        ParagraphStyle(
            name="TOCLevel1",
            fontName="Helvetica",
            fontSize=10,
            leading=16,
            textColor=SLATE,
            leftIndent=18,
            firstLineIndent=0,
            rightIndent=24,
            spaceBefore=6,
        ),
    ]

    return [
        Paragraph(
            "Table of Contents",
            styles["heading"],
        ),
        Spacer(1, 18),
        toc,
        PageBreak(),
    ]


def build_section_heading(
    title,
    styles,
    level=0,
    include_in_contents=True,
):
    """Create a heading with optional contents registration."""

    from reportlab.platypus import Paragraph
    from xml.sax.saxutils import escape

    style = (
        styles["heading"]
        if level == 0
        else styles["subheading"]
    )

    heading = Paragraph(escape(title), style)

    if include_in_contents:
        if level not in (0, 1):
            raise ValueError(
                "Unsupported table of contents level"
            )

        heading._toc_level = level

    return heading


def build_statistics_cards(statistics, styles):
    """Render assessment statistics as compact summary cards."""

    from reportlab.platypus import (
        Paragraph,
        Table,
        TableStyle,
        Spacer,
    )
    from reportlab.lib.enums import TA_CENTER
    from xml.sax.saxutils import escape

    if not statistics:
        return []

    label_style = ParagraphStyle(
        name="StatisticLabel",
        parent=styles["caption"],
        fontSize=9,
        leading=12,
        alignment=TA_CENTER,
        textColor=SLATE,
    )

    value_style = ParagraphStyle(
        name="StatisticValue",
        parent=styles["body"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=30,
        alignment=TA_CENTER,
        textColor=NAVY,
    )

    available_width = PAGE_WIDTH - 2 * MARGIN - 12
    gap = 10
    columns = 3
    card_width = (
        available_width - gap * (columns - 1)
    ) / columns

    story = []

    for start in range(0, len(statistics), columns):

        group = statistics[start:start + columns]

        cells = []
        widths = []

        for index, statistic in enumerate(group):

            card = Table(
                [
                    [Paragraph(
                        escape(str(statistic.label)),
                        label_style,
                    )],
                    [Paragraph(
                        escape(str(statistic.value)),
                        value_style,
                    )],
                ],
                colWidths=[card_width],
            )

            card.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
                ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
                ("TOPPADDING", (0, 0), (-1, 0), 12),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 12),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))

            if index:
                cells.append("")
                widths.append(gap)

            cells.append(card)
            widths.append(card_width)

        row = Table(
            [cells],
            colWidths=widths,
            hAlign="LEFT",
        )

        row.setStyle(TableStyle([
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))

        story.extend([row, Spacer(1, 12)])

    return story


def build_severity_chart(statistics):
    """Render a vector chart of security finding severities."""

    from reportlab.graphics.shapes import (
        Drawing,
        Rect,
        String,
        Line,
    )
    from reportlab.platypus import Spacer

    severity_order = (
        "Critical",
        "High",
        "Medium",
        "Low",
        "Informational",
        "Unclassified",
    )

    severity_colors = {
        "Critical": colors.HexColor("#991B1B"),
        "High": colors.HexColor("#DC2626"),
        "Medium": colors.HexColor("#D97706"),
        "Low": colors.HexColor("#2563EB"),
    "Informational": colors.HexColor("#64748B"),
    "Unclassified": colors.HexColor("#475569"),
        "Informational": colors.HexColor("#475569"),
        "Unclassified": colors.HexColor("#64748B"),
    }

    counts = {label: 0 for label in severity_order}
    seen = set()

    for statistic in statistics:
        label = statistic.label.strip().title()

        if label not in counts:
            raise ValueError(
                f"Unsupported severity: {label}"
            )

        if label in seen:
            raise ValueError(
                f"Duplicate severity: {label}"
            )

        if statistic.value < 0:
            raise ValueError(
                "Severity count cannot be negative"
            )

        counts[label] = statistic.value
        seen.add(label)

    width = PAGE_WIDTH - 2 * MARGIN - 12
    height = 150

    drawing = Drawing(width, height)

    label_width = 75
    value_width = 40
    bar_width = width - label_width - value_width

    maximum = max(max(counts.values()), 1)

    for index, severity in enumerate(severity_order):

        y = height - 20 - index * 28
        count = counts[severity]

        drawing.add(String(
            0, y + 3, severity,
            fontName="Helvetica",
            fontSize=10,
            fillColor=SLATE,
        ))

        drawing.add(Rect(
            label_width, y,
            bar_width, 13,
            fillColor=LIGHT,
            strokeColor=None,
        ))

        if count:
            drawing.add(Rect(
                label_width, y,
                bar_width * count / maximum, 13,
                fillColor=severity_colors[severity],
                strokeColor=None,
            ))

        drawing.add(String(
            width - 2, y + 3, str(count),
            fontName="Helvetica-Bold",
            fontSize=10,
            fillColor=NAVY,
            textAnchor="end",
        ))

    drawing.add(Line(
        0, 27, width, 27,
        strokeColor=BORDER,
        strokeWidth=0.6,
    ))

    drawing.add(String(
        0, 10, "Total security findings",
        fontName="Helvetica",
        fontSize=10,
        fillColor=SLATE,
    ))

    drawing.add(String(
        width - 2, 10, str(sum(counts.values())),
        fontName="Helvetica-Bold",
        fontSize=11,
        fillColor=NAVY,
        textAnchor="end",
    ))

    return [drawing, Spacer(1, 12)]


def build_report_table(report_table, styles):
    """Render structured report data with safe pagination."""

    from reportlab.platypus import (
        Paragraph,
        LongTable,
        TableStyle,
        Spacer,
    )
    from xml.sax.saxutils import escape

    headers = report_table.headers
    rows = report_table.rows

    if not headers:
        raise ValueError("Table must contain column headers")

    column_count = len(headers)

    for row in rows:
        if len(row) != column_count:
            raise ValueError(
                "Table row does not match column count"
            )

    available_width = PAGE_WIDTH - 2 * MARGIN - 12

    def cell(value, style):
        text = str(value) if value is not None else ""
        text = escape(text).replace("\n", "<br/>")
        return Paragraph(text or "—", style)

    data = [
        [
            cell(header, styles["table_header"])
            for header in headers
        ]
    ]

    for row in rows:
        data.append([
            cell(value, styles["table_cell"])
            for value in row
        ])

    if not rows:
        data.append([
            cell(
                "No records available" if index == 0 else "",
                styles["table_cell"],
            )
            for index in range(column_count)
        ])

    table = LongTable(
        data,
        colWidths=report_table_column_widths(
            headers, available_width
        ),
        repeatRows=1,
        splitByRow=1,
        splitInRow=1,
        hAlign="LEFT",
    )

    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [WHITE, LIGHT]),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, NAVY),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, BORDER),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
    ]

    if not rows:
        commands.append(
            ("SPAN", (0, 1), (-1, 1))
        )

    table.setStyle(TableStyle(commands))

    story = []

    if report_table.caption:
        caption = Paragraph(
            escape(report_table.caption),
            styles["subheading"],
        )
        caption.keepWithNext = True
        story.extend([caption, Spacer(1, 6)])

    story.extend([table, Spacer(1, 10)])

    return story


def build_report_paragraphs(paragraphs, styles):
    """Render report text without interpreting source markup."""

    from reportlab.platypus import Paragraph, Spacer
    from xml.sax.saxutils import escape

    story = []

    for value in paragraphs:

        if value is None:
            continue

        text = str(value).strip()

        if not text:
            continue

        safe_text = escape(text).replace("\n", "<br/>")

        story.extend([
            Paragraph(safe_text, styles["body"]),
            Spacer(1, 6),
        ])

    return story


def build_finding_heading(title, styles):
    """Render a distinct heading for an individual finding."""

    from reportlab.platypus import Paragraph
    from xml.sax.saxutils import escape

    style = ParagraphStyle(
        name="FindingHeading",
        parent=styles["subheading"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=18,
        textColor=NAVY,
        backColor=LIGHT,
        borderColor=BORDER,
        borderWidth=0.5,
        borderPadding=9,
        spaceBefore=12,
        spaceAfter=8,
        keepWithNext=True,
    )

    return Paragraph(escape(str(title)), style)


def build_finding_subheading(title, styles):
    """Render a heading within an individual finding."""

    from reportlab.platypus import Paragraph
    from xml.sax.saxutils import escape

    style = ParagraphStyle(
        name="FindingSubheading",
        parent=styles["subheading"],
        fontSize=11,
        leading=15,
        spaceBefore=8,
        spaceAfter=4,
        keepWithNext=True,
    )

    return Paragraph(escape(str(title)), style)


def build_finding_metadata(report_table, styles):
    """Present finding metadata as labeled information blocks."""

    from reportlab.platypus import (
        Paragraph,
        Table,
        TableStyle,
        Spacer,
    )
    from xml.sax.saxutils import escape

    metadata = {}

    for row in report_table.rows:
        if len(row) != 2:
            raise ValueError(
                "Finding metadata requires label-value pairs"
            )

        label, value = row
        metadata[str(label).strip().casefold()] = str(value)

    severity_colors = {
        "critical": colors.HexColor("#991B1B"),
        "high": colors.HexColor("#DC2626"),
        "medium": colors.HexColor("#D97706"),
        "low": colors.HexColor("#2563EB"),
    }

    label_style = ParagraphStyle(
        name="FindingMetadataLabel",
        parent=styles["caption"],
        fontSize=9,
        leading=12,
        textColor=MUTED,
    )

    def field(label, value):
        value_style = ParagraphStyle(
            name="FindingMetadataValue",
            parent=styles["body"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=15,
        )

        if label.casefold() == "severity":
            value_style.textColor = severity_colors.get(
                value.casefold(), SLATE
            )

        return [
            Paragraph(escape(label), label_style),
            Spacer(1, 3),
            Paragraph(escape(value or "Not recorded"), value_style),
        ]

    preferred = (
        "severity",
        "verification", "verification status",
        "detection source",
        "source test",
        "affected endpoint",
    )

    ordered = [
        key for key in preferred if key in metadata
    ]

    ordered.extend(
        key for key in metadata if key not in preferred
    )

    if not ordered:
        return []

    width = PAGE_WIDTH - 2 * MARGIN - 12

    rows = []
    spans = []
    pending = []

    for key in ordered:

        label = key.capitalize()
        block = field(label, metadata[key])

        if key == "affected endpoint":

            if pending:
                rows.append(pending + [""])
                pending = []

            spans.append(len(rows))
            rows.append([block, ""])

        else:
            pending.append(block)

            if len(pending) == 2:
                rows.append(pending)
                pending = []

    if pending:
        rows.append(pending + [""])

    table = Table(
        rows,
        colWidths=[width / 2, width / 2],
        hAlign="LEFT",
    )

    commands = [
        ("BACKGROUND", (0, 0), (-1, -1), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, BORDER),
    ]

    for row_index in spans:
        commands.append(
            ("SPAN", (0, row_index), (1, row_index))
        )

    table.setStyle(TableStyle(commands))

    return [table, Spacer(1, 12)]


def build_report_section(
    section,
    styles,
    number="",
    depth=0,
    within_finding=False,
):
    """Recursively render structured report sections."""

    import re
    from reportlab.platypus import Spacer

    title = section.title.strip()

    is_finding = bool(
        re.match(r"^F-\d+\b", title)
    )

    finding_context = within_finding or is_finding

    display_title = (
        f"{number}. {title}"
        if number and depth == 0
        else f"{number} {title}"
        if number
        else title
    )

    story = []

    if is_finding:
        story.append(
            build_finding_heading(title, styles)
        )

    elif within_finding:
        story.append(
            build_finding_subheading(title, styles)
        )

    else:
        story.append(
            build_section_heading(
                display_title,
                styles,
                level=0 if depth == 0 else 1,
                include_in_contents=(
                    depth == 0
                    or (
                        depth == 1
                        and title.casefold() in (
                            "findings overview",
                            "detailed findings",
                        )
                    )
                ),
            )
        )

    story.append(Spacer(1, 8))

    story.extend(
        build_report_paragraphs(
            section.paragraphs,
            styles,
        )
    )

    if section.statistics:

        if title.casefold() == "severity distribution":
            story.extend(
                build_severity_chart(
                    section.statistics
                )
            )

        else:
            story.extend(
                build_statistics_cards(
                    section.statistics,
                    styles,
                )
            )

    for report_table in section.tables:

        headers = tuple(
            str(header).strip().casefold()
            for header in report_table.headers
        )

        if (
            is_finding
            and headers in (
            ("field", "value"),
            ("finding information", "details"),
        )
        ):
            story.extend(
                build_finding_metadata(
                    report_table,
                    styles,
                )
            )

        else:
            story.extend(
                build_report_table(
                    report_table,
                    styles,
                )
            )

    for index, subsection in enumerate(
        section.subsections, start=1
    ):

        subsection_number = ""

        if (
            depth == 0
            and number
            and subsection.title.strip().casefold()
            in (
                "findings overview",
                "detailed findings",
            )
        ):
            subsection_number = f"{number}.{index}"

        story.extend(
            build_report_section(
                subsection,
                styles,
                number=subsection_number,
                depth=depth + 1,
                within_finding=finding_context,
            )
        )

    story.append(Spacer(1, 6))

    if is_finding:
        from reportlab.platypus import KeepTogether, Table

        metadata_index = next(
            (
                index
                for index, flowable in enumerate(story)
                if isinstance(flowable, Table)
            ),
            None,
        )

        if metadata_index is not None:
            boundary = metadata_index + 1

            story = [
                KeepTogether(story[:boundary]),
                *story[boundary:],
            ]

    return story


def render_pdf_document(content):
    """Render complete structured report content as PDF bytes."""

    from io import BytesIO
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import Frame, PageTemplate

    styles = report_styles()
    buffer = BytesIO()

    document = ReportPDFDocument(
        buffer,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=72,
        bottomMargin=60,
        title=content.title,
        author="ANTIC - UPTIP",
        subject=content.assessment_name,
    )

    frame = Frame(
        document.leftMargin,
        document.bottomMargin,
        document.width,
        document.height,
        id="report-content",
    )

    def page_callback(canvas, doc):
        draw_report_page(canvas, doc, content)

    document.addPageTemplates([
        PageTemplate(
            id="report",
            frames=[frame],
            onPage=page_callback,
        )
    ])

    story = build_cover_page(content, styles)

    if content.include_contents and content.sections:
        story.extend(
            build_table_of_contents(styles)
        )

    for index, section in enumerate(
        content.sections, start=1
    ):
        story.extend(
            build_report_section(
                section,
                styles,
                number=str(index),
            )
        )

    if content.include_contents and content.sections:
        document.multiBuild(story)
    else:
        document.build(story)

    result = buffer.getvalue()

    if not result.startswith(b"%PDF-"):
        raise ValueError("Invalid generated PDF document")

    return result


def report_table_column_widths(headers, available_width):
    """Allocate column widths according to table content."""

    key = tuple(
        str(header).strip().casefold()
        for header in headers
    )

    layouts = {
        ("assessment information", "details"):
            (0.32, 0.68),

        ("authorized scope", "type", "tcp ports"):
            (0.45, 0.23, 0.32),

        ("target", "type", "scope status"):
            (0.48, 0.25, 0.27),

        ("testing activity", "tool", "target", "status"):
            (0.34, 0.15, 0.32, 0.19),

        ("host address", "discovery status"):
            (0.65, 0.35),

        ("host", "port", "protocol", "service",
         "state", "version"):
            (0.28, 0.09, 0.13, 0.19, 0.12, 0.19),

        ("reference", "security finding",
         "severity", "affected target"):
            (0.13, 0.39, 0.14, 0.34),

        ("detection source", "observed evidence"):
            (0.22, 0.78),

        ("priority", "finding reference",
         "recommended action"):
            (0.19, 0.18, 0.63),

        ("finding information", "details"):
            (0.30, 0.70),

        ("field", "value"):
            (0.30, 0.70),
    }

    if not key:
        raise ValueError("Table headers required")

    weights = layouts.get(
        key,
        tuple(1 for _ in key),
    )

    total = sum(weights)

    return [
        available_width * weight / total
        for weight in weights
    ]
