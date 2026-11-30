"""Structured HTML reports using the approved UPTIP design."""

import base64
import re
from pathlib import Path

from jinja2 import Environment, StrictUndefined


SEVERITY_COLORS = {
    "Critical": "#991B1B",
    "High": "#DC2626",
    "Medium": "#D97706",
    "Low": "#2563EB",
    "Informational": "#64748B",
    "Unclassified": "#475569",
}

NUMBERED_SUBSECTIONS = (
    "findings overview",
    "detailed findings",
)


def prepare_sections(content):
    contents = []

    def prepare(section, path, number="", depth=0,
                within_finding=False):
        title = section.title.strip()
        is_finding = bool(re.match(r"^F-\d+\b", title))
        anchor = "section-" + "-".join(map(str, path))

        display_title = title
        if number and not (is_finding or within_finding):
            separator = ". " if depth == 0 else " "
            display_title = number + separator + title

        if not (is_finding or within_finding) and (
            depth == 0 or (
                depth == 1
                and title.casefold() in NUMBERED_SUBSECTIONS
            )
        ):
            contents.append({
                "id": anchor,
                "title": display_title,
                "depth": depth,
            })

        chart = None
        if section.statistics and title.casefold() == "severity distribution":
            counts = dict.fromkeys(SEVERITY_COLORS, 0)
            seen = set()

            for statistic in section.statistics:
                label = statistic.label.strip().title()
                if label not in counts or label in seen:
                    raise ValueError("Invalid severity distribution")
                if statistic.value < 0:
                    raise ValueError("Negative severity count")
                counts[label] = statistic.value
                seen.add(label)

            maximum = max(1, *counts.values())
            chart = {
                "rows": [
                    {
                        "label": label,
                        "value": count,
                        "width": count / maximum * 100,
                        "color": SEVERITY_COLORS[label],
                    }
                    for label, count in counts.items()
                ],
                "total": sum(counts.values()),
            }

        tables = []
        for table in section.tables:
            if not table.headers:
                raise ValueError("Missing table headers")
            if any(len(row) != len(table.headers) for row in table.rows):
                raise ValueError("Invalid table row")

            headers = tuple(
                str(h).strip().casefold()
                for h in table.headers
            )
            metadata = is_finding and headers in (
                ("field", "value"),
                ("finding information", "details"),
            )

            rows = table.rows
            if metadata:
                preferred = (
                    "severity", "verification",
                    "verification status", "detection source",
                    "source test", "affected endpoint",
                )
                rows = sorted(
                    rows,
                    key=lambda row: (
                        preferred.index(str(row[0]).strip().casefold())
                        if str(row[0]).strip().casefold() in preferred
                        else len(preferred)
                    ),
                )

            tables.append({
                "headers": table.headers,
                "rows": rows,
                "caption": table.caption,
                "metadata": metadata,
            })

        children = []
        for index, child in enumerate(section.subsections, 1):
            child_number = ""
            if depth == 0 and number and (
                child.title.strip().casefold()
                in NUMBERED_SUBSECTIONS
            ):
                child_number = f"{number}.{index}"

            children.append(prepare(
                child, (*path, index), child_number,
                depth + 1, within_finding or is_finding,
            ))

        return {
            "id": anchor,
            "title": display_title,
            "depth": depth,
            "finding": is_finding,
            "within_finding": within_finding,
            "paragraphs": section.paragraphs,
            "statistics": section.statistics,
            "chart": chart,
            "tables": tables,
            "children": children,
        }

    sections = [
        prepare(section, (index,), str(index))
        for index, section in enumerate(content.sections, 1)
    ]
    return sections, contents


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{{ content.title }}</title>
<style>
:root {
    --navy: #17365D;
    --slate: #475569;
    --muted: #64748B;
    --border: #DCE3EB;
    --light: #F4F7FA;
    --body: #1E293B;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    background: var(--light);
    color: var(--body);
    font: 10pt/1.5 Arial, Helvetica, sans-serif;
    overflow-wrap: anywhere;
}
.report {
    max-width: 210mm;
    margin: 24px auto;
    background: white;
    padding: 48pt;
}
.cover { min-height: 245mm; }
.brand {
    display: flex;
    align-items: center;
    gap: 12pt;
    color: var(--navy);
    font-size: 26pt;
    font-weight: bold;
}
.brand img { width: 42pt; height: 42pt; object-fit: contain; }
.caption { color: var(--muted); font-size: 9pt; }
.brand-rule { border: 0; border-top: 2pt solid var(--navy); }
.cover-title { margin-top: 85pt; }
.cover h1 {
    font-size: 30pt;
    line-height: 1.2;
    color: var(--navy);
    margin: 8pt 0 16pt;
}
.assessment-name {
    font-size: 18pt;
    color: var(--slate);
}
.cover-metadata { margin: 36pt 0 45pt; }
.cover-metadata div {
    display: grid;
    grid-template-columns: 150pt 1fr;
    border-bottom: 1px solid var(--border);
    padding: 9pt 0;
}
dt { color: var(--muted); font-size: 9pt; }
dd { margin: 0; }
.confidential {
    color: #991B1B;
    font-weight: bold;
    text-align: center;
}
.cover-agency {
    margin-top: 45pt;
    padding-top: 10pt;
    border-top: 1px solid var(--navy);
}
.cover-agency strong { color: var(--navy); font-size: 13pt; }
.report-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12pt;
    padding-bottom: 10pt;
    border-bottom: 1px solid var(--navy);
    color: var(--slate);
}
.header-brand {
    display: flex;
    align-items: center;
    gap: 8pt;
    color: var(--navy);
    font-size: 12pt;
    font-weight: bold;
}
.header-brand img { width: 22pt; height: 22pt; }
h2 {
    color: var(--navy);
    font-size: 19pt;
    line-height: 25pt;
    margin: 18pt 0 12pt;
}
h3, h4, h5, h6 {
    color: var(--navy);
    font-size: 13pt;
    line-height: 18pt;
    margin: 12pt 0 8pt;
}
p { margin: 0 0 8pt; white-space: pre-wrap; }
.contents { padding-bottom: 24pt; }
.contents a {
    display: block;
    color: var(--navy);
    text-decoration: none;
    border-bottom: 1px solid var(--border);
    padding: 9pt 0;
    font-weight: bold;
}
.contents a.nested {
    padding-left: 18pt;
    font-weight: normal;
    color: var(--slate);
}
.statistics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10pt;
    margin: 12pt 0;
}
.statistic {
    border: 1px solid var(--border);
    background: var(--light);
    text-align: center;
    padding: 12pt 6pt;
}
.statistic span { color: var(--slate); font-size: 9pt; }
.statistic strong {
    display: block;
    color: var(--navy);
    font-size: 24pt;
}
.severity-chart { margin: 12pt 0; break-inside: avoid; }
.severity-row {
    display: grid;
    grid-template-columns: 75pt minmax(0, 1fr) 40pt;
    align-items: center;
    margin-bottom: 15pt;
}
.severity-row span { color: var(--slate); }
.severity-row strong { text-align: right; color: var(--navy); }
.bar { height: 13pt; background: var(--light); }
.bar-fill { height: 100%; }
.chart-total {
    display: flex;
    justify-content: space-between;
    border-top: 1px solid var(--border);
    padding-top: 10pt;
}
table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
    border: 1px solid var(--border);
    margin: 8pt 0 10pt;
    font-size: 9pt;
}
caption {
    text-align: left;
    font-size: 13pt;
    font-weight: bold;
    color: var(--navy);
    padding-bottom: 6pt;
}
th, td {
    padding: 8pt 7pt;
    vertical-align: top;
    text-align: left;
    white-space: pre-wrap;
    border-bottom: 1px solid var(--border);
}
thead th { background: var(--navy); color: white; }
tbody tr:nth-child(even) { background: var(--light); }
.finding-heading {
    background: var(--light);
    border: 1px solid var(--border);
    padding: 9pt;
}
.finding-subheading { font-size: 11pt; line-height: 15pt; }
.finding-metadata {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    border: 1px solid var(--border);
    margin: 10pt 0 12pt;
}
.finding-metadata div {
    padding: 10pt 12pt;
    border-bottom: 1px solid var(--border);
}
.finding-metadata .endpoint { grid-column: 1 / -1; }
.finding-metadata dd { font-weight: bold; margin-top: 3pt; }
.report-footer {
    display: flex;
    justify-content: space-between;
    gap: 12pt;
    border-top: 1px solid var(--border);
    margin-top: 24pt;
    padding-top: 10pt;
    font-size: 8pt;
    color: var(--muted);
}
@media (max-width: 600px) {
    .report { margin: 0; padding: 20px; }
    .cover { min-height: auto; padding-bottom: 32px; }
    .cover-metadata div { grid-template-columns: 1fr; }
    .statistics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .finding-metadata { grid-template-columns: 1fr; }
}
@page { size: A4; margin: 20mm 17mm; }
@media print {
    body { background: white; }
    .report { margin: 0; padding: 0; max-width: none; }
    .cover { min-height: auto; break-after: page; }
    .contents { break-after: page; }
    h2, h3, h4, h5, h6 { break-after: avoid; page-break-after: avoid; }
    h2 + p, h3 + p, h4 + p, h5 + p, h6 + p { break-before: avoid; }
    thead { display: table-header-group; }
    .statistic, .severity-row { break-inside: avoid; }
    * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
</style>
</head>
<body>
<main class="report">
<section class="cover">
    <div class="brand">
        <img src="{{ logo }}" alt="Official UPTIP logo">
        <span>UPTIP</span>
    </div>
    <p class="caption">Unified Penetration Testing Intelligent Platform</p>
    <hr class="brand-rule">
    <div class="cover-title">
        <p class="caption">SECURITY ASSESSMENT</p>
        <h1>{{ content.title }}</h1>
        <p class="assessment-name">{{ content.assessment_name }}</p>
    </div>
    <dl class="cover-metadata">
        <div><dt>Assessment reference</dt><dd>{{ content.assessment_reference }}</dd></div>
        <div><dt>Prepared by</dt><dd>{{ content.prepared_by }}</dd></div>
        <div><dt>Report date</dt><dd>{{ content.report_date }}</dd></div>
    </dl>
    <p class="confidential">{{ content.confidentiality }}</p>
    <p class="caption" style="text-align:center">For authorized recipients only</p>
    <div class="cover-agency">
        <strong>ANTIC</strong>
        <p class="caption">National Agency for Information and Communication Technologies</p>
    </div>
</section>

<header class="report-header">
    <div class="header-brand">
        <img src="{{ logo }}" alt="">
        UPTIP
    </div>
    <span>{{ content.title }}</span>
</header>

{% if content.include_contents and contents %}
<nav class="contents" aria-label="Table of Contents">
    <h2>Table of Contents</h2>
    {% for entry in contents %}
    <a href="#{{ entry.id }}" class="{{ 'nested' if entry.depth else '' }}">{{ entry.title }}</a>
    {% endfor %}
</nav>
{% endif %}

{% macro render_section(section) %}
<section id="{{ section.id }}">
    {% set level = [section.depth + 2, 6] | min %}
    <h{{ level }} class="{{ 'finding-heading' if section.finding else 'finding-subheading' if section.within_finding else '' }}">{{ section.title }}</h{{ level }}>

    {% for paragraph in section.paragraphs %}
        {% if paragraph is not none and paragraph|string|trim %}
        <p>{{ paragraph }}</p>
        {% endif %}
    {% endfor %}

    {% if section.chart %}
    <div class="severity-chart">
        {% for row in section.chart.rows %}
        <div class="severity-row">
            <span>{{ row.label }}</span>
            <div class="bar" aria-hidden="true">
                <div class="bar-fill" style="width:{{ row.width }}%;background:{{ row.color }}"></div>
            </div>
            <strong>{{ row.value }}</strong>
        </div>
        {% endfor %}
        <div class="chart-total">
            <span>Total security findings</span>
            <strong>{{ section.chart.total }}</strong>
        </div>
    </div>
    {% elif section.statistics %}
    <div class="statistics">
        {% for statistic in section.statistics %}
        <div class="statistic">
            <span>{{ statistic.label }}</span>
            <strong>{{ statistic.value }}</strong>
        </div>
        {% endfor %}
    </div>
    {% endif %}

    {% for table in section.tables %}
        {% if table.metadata %}
        {% if table.caption %}<h4>{{ table.caption }}</h4>{% endif %}
        <dl class="finding-metadata">
            {% for row in table.rows %}
            <div class="{{ 'endpoint' if row[0]|trim|lower == 'affected endpoint' else '' }}">
                <dt>{{ row[0] }}</dt>
                <dd {% if row[0]|trim|lower == 'severity' %}style="color:{{ severity_colors.get(row[1]|trim|title, '#475569') }}"{% endif %}>{{ row[1] or 'Not recorded' }}</dd>
            </div>
            {% endfor %}
        </dl>
        {% else %}
        <table>
            {% if table.caption %}<caption>{{ table.caption }}</caption>{% endif %}
            <thead><tr>
                {% for header in table.headers %}
                <th scope="col">{{ header }}</th>
                {% endfor %}
            </tr></thead>
            <tbody>
                {% for row in table.rows %}
                <tr>
                    {% for cell in row %}
                    <td>{{ cell if cell is not none and cell != '' else '—' }}</td>
                    {% endfor %}
                </tr>
                {% else %}
                <tr><td colspan="{{ table.headers|length }}">No records available</td></tr>
                {% endfor %}
            </tbody>
        </table>
        {% endif %}
    {% endfor %}

    {% for child in section.children %}
        {{ render_section(child) }}
    {% endfor %}
</section>
{% endmacro %}

{% for section in sections %}
    {{ render_section(section) }}
{% endfor %}

<footer class="report-footer">
    <strong class="confidential">{{ content.confidentiality }}</strong>
    <span>{{ content.assessment_reference }}</span>
    <span>ANTIC | UPTIP</span>
</footer>
</main>
</body>
</html>
"""


def render_html_document(content):
    """Render structured report content as self-contained HTML."""
    logo_path = (
        Path(__file__).resolve().parent
        / "assets" / "uptip-official-logo.svg"
    )
    logo = "data:image/svg+xml;base64," + base64.b64encode(
        logo_path.read_bytes()
    ).decode("ascii")

    sections, contents = prepare_sections(content)

    environment = Environment(
        autoescape=True,
        undefined=StrictUndefined,
    )

    return environment.from_string(HTML_TEMPLATE).render(
        content=content,
        sections=sections,
        contents=contents,
        logo=logo,
        severity_colors=SEVERITY_COLORS,
    ).encode("utf-8")
