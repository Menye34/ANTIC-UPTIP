"""Render security assessment reports into PDF, HTML and DOCX."""

from dataclasses import dataclass
from io import BytesIO
from hashlib import sha256
from xml.sax.saxutils import escape
import re

from jinja2 import Environment, StrictUndefined
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    PageBreak,
)

from .report_content import ReportContent, build_report_content
from .report_schemas import ReportSnapshot, ReportType, ReportFormat


MAX_REPORT_BYTES = 32 * 1024 * 1024

MEDIA_TYPES = {
    "PDF": "application/pdf",
    "HTML": "text/html",
    "DOCX": (
        "application/vnd.openxmlformats-officedocument"
        ".wordprocessingml.document"
    ),
}


@dataclass(frozen=True)
class RenderedReport:
    filename: str
    media_type: str
    content: bytes
    digest: str
    size_bytes: int


def clean_text(value: str) -> str:
    """Remove characters that are invalid in XML documents."""
    return re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]",
        "\ufffd",
        value,
    )


def pdf_text(value: str) -> str:
    return escape(clean_text(value)).replace("\n", "<br/>")


def render_pdf(content: ReportContent) -> bytes:
    """Render structured report content as PDF."""
    from app.report_pdf_layout import render_pdf_document

    return render_pdf_document(content)


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline';
               base-uri 'none'; form-action 'none'">
<title>{{ content.title }}</title>
<style>
    * { box-sizing: border-box; }
    body {
        font-family: Arial, sans-serif;
        color: #1e293b;
        background: #f1f5f9;
        line-height: 1.6;
        margin: 0;
        padding: 32px;
    }
    main {
        max-width: 900px;
        margin: auto;
        background: white;
        padding: 48px;
    }
    header {
        border-bottom: 3px solid #17365d;
        padding-bottom: 32px;
        margin-bottom: 32px;
    }
    h1, h2 { color: #17365d; }
    h1 { font-size: 30px; }
    h2 {
        font-size: 20px;
        border-bottom: 1px solid #e2e8f0;
        padding-bottom: 8px;
    }
    section { margin-bottom: 32px; }
    p {
        white-space: pre-wrap;
        overflow-wrap: anywhere;
    }
    .classification {
        color: #64748b;
        font-size: 12px;
        font-weight: bold;
    }
    footer {
        border-top: 1px solid #e2e8f0;
        color: #64748b;
        font-size: 12px;
        padding-top: 16px;
    }
    @media print {
        body { background: white; padding: 0; }
        main { padding: 0; }
        h2 { break-after: avoid; }
    }
    @media (max-width: 600px) {
        body { padding: 8px; }
        main { padding: 20px; }
    }
</style>
</head>
<body>
<main>
<header>
    <strong>ANTIC | UPTIP</strong>
    <p>Unified Penetration Testing Intelligent Platform</p>
    <h1>{{ content.title }}</h1>
    <h2>{{ content.assessment_name }}</h2>
    <p class="classification">
        CONFIDENTIAL — SECURITY ASSESSMENT
    </p>
</header>
{% for section in content.sections %}
<section>
    <h2>{{ section.title }}</h2>
    {% for paragraph in section.paragraphs %}
    <p>{{ paragraph }}</p>
    {% endfor %}
</section>
{% endfor %}
<footer>ANTIC | UPTIP | Confidential</footer>
</main>
</body>
</html>
"""


def render_html(content: ReportContent) -> bytes:
    environment = Environment(
        autoescape=True,
        undefined=StrictUndefined,
    )
    template = environment.from_string(HTML_TEMPLATE)
    return clean_text(
        template.render(content=content)
    ).encode("utf-8")


def render_docx(content: ReportContent) -> bytes:
    document = Document()
    document.core_properties.title = clean_text(content.title)
    document.core_properties.author = "ANTIC — UPTIP"

    section = document.sections[0]
    section.page_width = Inches(8.27)
    section.page_height = Inches(11.69)
    section.top_margin = Inches(0.75)
    section.bottom_margin = Inches(0.75)
    section.left_margin = Inches(0.75)
    section.right_margin = Inches(0.75)

    normal = document.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = Pt(10)

    for name in ("Title", "Heading 1", "Heading 2"):
        document.styles[name].font.color.rgb = RGBColor.from_string(
            "17365D"
        )

    document.add_heading("ANTIC", 0)
    document.add_paragraph(
        "Unified Penetration Testing Intelligent Platform"
    )
    document.add_heading(clean_text(content.title), 0)
    document.add_heading(clean_text(content.assessment_name), 2)
    document.add_paragraph(
        "CONFIDENTIAL — SECURITY ASSESSMENT"
    )

    document.add_page_break()

    for report_section in content.sections:
        document.add_heading(
            clean_text(report_section.title), level=1
        )
        for paragraph in report_section.paragraphs:
            document.add_paragraph(clean_text(paragraph))

    section.footer.paragraphs[0].text = (
        "ANTIC | UPTIP | Confidential"
    )

    output = BytesIO()
    document.save(output)
    return output.getvalue()


def render_report(
    snapshot: ReportSnapshot,
    report_type: ReportType,
    report_format: ReportFormat,
) -> RenderedReport:
    renderers = {
        "PDF": render_pdf,
        "HTML": render_html,
        "DOCX": render_docx,
    }

    if report_format not in renderers:
        raise ValueError("Unsupported report format")

    content = build_report_content(snapshot, report_type)
    artifact = renderers[report_format](content)

    if not artifact or len(artifact) > MAX_REPORT_BYTES:
        raise ValueError("Generated report exceeds permitted size")

    reference = re.sub(
        r"[^A-Za-z0-9_-]",
        "_",
        snapshot.assessment.reference,
    )[:80].strip("_-") or "assessment"

    filename = (
        f"UPTIP-{reference}-{report_type}."
        f"{report_format.lower()}"
    )

    return RenderedReport(
        filename=filename,
        media_type=MEDIA_TYPES[report_format],
        content=artifact,
        digest=sha256(artifact).hexdigest(),
        size_bytes=len(artifact),
    )
