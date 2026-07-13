from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from carfuzz_client.online_testing.replay.replay_report import ReplayReport


def export_replay_report(report: ReplayReport, output_dir: str | Path) -> tuple[Path, Path | None]:
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    md_path = target_dir / "replay_report.md"
    pdf_path = target_dir / "replay_report.pdf"
    md_path.write_text(report.to_markdown(), encoding="utf-8")
    try:
        _write_reportlab_pdf(pdf_path, report)
    except ImportError as exc:
        error_path = target_dir / "replay_report_pdf_error.txt"
        error_path.write_text(
            f"PDF generation skipped because reportlab is unavailable: {exc}",
            encoding="utf-8",
        )
        return md_path, None
    return md_path, pdf_path


def _write_reportlab_pdf(path: Path, report: ReplayReport) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.pdfbase.pdfmetrics import registerFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    registerFont(UnicodeCIDFont("STSong-Light"))
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReplayTitle",
        parent=styles["Title"],
        fontName="STSong-Light",
        fontSize=18,
        leading=24,
        spaceAfter=16,
    )
    section_style = ParagraphStyle(
        "ReplaySection",
        parent=styles["Heading2"],
        fontName="STSong-Light",
        fontSize=12.5,
        leading=17,
        spaceBefore=8,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ReplayBody",
        parent=styles["BodyText"],
        fontName="STSong-Light",
        fontSize=9.5,
        leading=14,
        spaceAfter=3,
    )

    story: list[Any] = [Paragraph(escape(report.title), title_style)]
    for section in report.sections:
        story.append(Paragraph(escape(section.title), section_style))
        rows = [[Paragraph(escape(line or " "), body_style)] for line in section.lines]
        table = Table(rows, colWidths=[180 * mm])
        table.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (-1, -1), "STSong-Light"),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.HexColor("#D8DEE9")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.15, colors.HexColor("#E5E9F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 7))

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=report.title,
    )
    doc.build(story)
