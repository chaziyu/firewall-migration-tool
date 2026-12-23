"""Generate offline TSF health and diagnostic reports in Excel, Word, or PDF."""

from __future__ import annotations

from collections import Counter
import io


def _clean(value):
    return "".join(c for c in str(value or "") if c in "\n\t" or
                   (ord(c) >= 32 and not 0xD800 <= ord(c) <= 0xDFFF and ord(c) not in (0xFFFE, 0xFFFF)))


def _sectioned_excel(sections, title):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    wb.remove(wb.active)
    fields = ("Item", "Value", "Source", "Lines", "Source time")
    for section in sections:
        ws = wb.create_sheet(section["title"][:31])
        ws.append(fields)
        for row in section["rows"]:
            ws.append([_clean(row.get(field))[:32767] for field in fields])
        for row in ws.iter_rows():
            for cell in row:
                cell.data_type = "s"
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="23415B")
        for i, width in enumerate((30, 85, 45, 14, 24), 1):
            ws.column_dimensions[get_column_letter(i)].width = width
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
    wb.properties.title = title
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def excel_report(
    rows: list[dict],
    scanned: int,
    skipped: int,
    customer: str,
    title: str = "Firewall Health Check",
    *,
    sections=None,
) -> bytes:
    """Build a formatted Excel workbook for health or diagnostic observations."""
    if sections is not None:
        return _sectioned_excel(sections, title)
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append([title, customer])
    ws.append(["Files inspected", scanned])
    ws.append(["Candidates skipped", skipped])
    ws.append(["Scope", "Offline snapshot; unknown does not imply healthy"])
    for status, count in sorted(Counter(str(r.get("Status", "Unknown")) for r in rows).items()):
        ws.append([status, count])
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 70

    detail = wb.create_sheet("Findings")
    fields = ["Metric", "Value", "Status", "Source", "Line", "Command", "Evidence"]
    detail.append(fields)
    for row in rows:
        detail.append([str(row.get(k, "") or "")[:32767] for k in fields])

    for sheet in wb:
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="23415B")
        for row in sheet.iter_rows():
            for cell in row:
                if cell.data_type == "f":
                    cell.data_type = "s"
                cell.alignment = Alignment(vertical="top", wrap_text=True)

    for i, width in enumerate([28, 35, 18, 45, 12, 38, 80], 1):
        detail.column_dimensions[get_column_letter(i)].width = width
    detail.freeze_panes = "A2"
    detail.auto_filter.ref = detail.dimensions

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def word_report(
    rows: list[dict],
    scanned: int,
    skipped: int,
    customer: str,
    title: str = "Firewall Health Check",
    *,
    sections=None,
) -> bytes:
    """Build a formatted Word (.docx) report for health or diagnostic observations."""
    from docx import Document

    doc = Document()
    doc.add_heading(title, 0)
    if sections is not None:
        for section in sections:
            doc.add_heading(_clean(section["title"]), 1)
            for row in section["rows"]:
                doc.add_heading(_clean(row.get("Item")), 2)
                for field in ("Value", "Source", "Lines", "Source time"):
                    if row.get(field):
                        doc.add_paragraph(f"{field}: {_clean(row[field])}")
        out = io.BytesIO()
        doc.save(out)
        return out.getvalue()
    if customer:
        doc.add_paragraph(customer)
    doc.add_paragraph(
        f"Files inspected: {scanned}; candidates skipped: {skipped}. Offline snapshot only."
    )
    doc.add_heading("Executive summary", 1)
    for status, count in sorted(Counter(str(r.get("Status", "Unknown")) for r in rows).items()):
        doc.add_paragraph(f"{status}: {count}")
    doc.add_heading("Findings and evidence", 1)
    for r in rows:
        doc.add_heading(str(r.get("Metric", "Finding")), 2)
        doc.add_paragraph(f"{r.get('Status', 'Unknown')}: {r.get('Value', '')}")
        doc.add_paragraph(f"Source: {r.get('Source', '')} | Line: {r.get('Line', '')}")
        doc.add_paragraph(str(r.get("Evidence", "")))
    doc.add_paragraph(
        "Review warnings and unknown metrics against current device telemetry before making changes."
    )
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def pdf_report(
    rows: list[dict],
    scanned: int,
    skipped: int,
    customer: str,
    title: str = "Firewall Health Check",
    *,
    sections=None,
) -> bytes:
    """Build a formatted PDF report for health or diagnostic observations."""
    from xml.sax.saxutils import escape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    out = io.BytesIO()
    styles = getSampleStyleSheet()
    story = []

    def add(value: object, style: str = "BodyText") -> None:
        cleaned = _clean(value)
        story.append(Paragraph(escape(cleaned).replace("\n", "<br/>"), styles[style]))

    add(title, "Title")
    if sections is not None:
        for section in sections:
            add(section["title"], "Heading1")
            for row in section["rows"]:
                add(row.get("Item"), "Heading2")
                for field in ("Value", "Source", "Lines", "Source time"):
                    if row.get(field):
                        add(f"{field}: {row[field]}")
                story.append(Spacer(1, 6))
        SimpleDocTemplate(out).build(story)
        return out.getvalue()
    if customer:
        add(customer)
    add(f"Files inspected: {scanned}; candidates skipped: {skipped}. Offline snapshot only.")
    add("Executive summary", "Heading1")
    for status, count in sorted(Counter(str(r.get("Status", "Unknown")) for r in rows).items()):
        add(f"{status}: {count}")
    add("Findings and evidence", "Heading1")
    for r in rows:
        add(r.get("Metric", "Finding"), "Heading2")
        add(f"{r.get('Status', 'Unknown')}: {r.get('Value', '')}")
        add(f"Source: {r.get('Source', '')} | Line: {r.get('Line', '')}")
        add(r.get("Evidence", ""))
        story.append(Spacer(1, 8))
    add("Review warnings and unknown metrics against current device telemetry before making changes.")
    SimpleDocTemplate(out).build(story)
    return out.getvalue()
