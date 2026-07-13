from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping

from carfuzz_client.analyzers.protocol_stats import ProtocolStats
from carfuzz_client.demo.demo_result_parser import SimFuzzSummary
from carfuzz_client.reports.offline_report import (
    REPORT_FILENAME,
    REPORT_TITLE,
    ReportSection,
    build_report_sections,
)
from carfuzz_client.testcase.offline_testcase_generator import CandidateTestCase
from carfuzz_client.validators.bench_data_validator import ValidationResult


def write_final_pdf_report(
    out_dir: str | Path,
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    seed_rows: Iterable[Mapping[str, Any]],
    candidate_testcases: Iterable[CandidateTestCase],
    generated_seed_count: int,
    sim_summary: SimFuzzSummary | Mapping[str, Any] | None = None,
    task_id: str = "offline_task",
) -> Path:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = output_dir / REPORT_FILENAME
    sections = build_report_sections(
        stats=stats,
        validation_result=validation_result,
        candidate_testcases=list(candidate_testcases),
        generated_seed_count=generated_seed_count,
        seed_rows=[dict(row) for row in seed_rows],
        sim_summary=sim_summary,
        task_id=task_id,
    )
    try:
        _write_reportlab_pdf(pdf_path, sections)
    except ImportError:
        _write_basic_cjk_pdf(pdf_path, sections)
    return pdf_path


def _write_reportlab_pdf(path: Path, sections: list[ReportSection]) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.pdfbase.pdfmetrics import registerFont
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    registerFont(UnicodeCIDFont("STSong-Light"))
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CarFuzzTitle",
        parent=styles["Title"],
        fontName="STSong-Light",
        fontSize=20,
        leading=26,
        spaceAfter=18,
    )
    section_style = ParagraphStyle(
        "CarFuzzSection",
        parent=styles["Heading2"],
        fontName="STSong-Light",
        fontSize=13,
        leading=17,
        spaceBefore=8,
        spaceAfter=8,
    )
    body_style = ParagraphStyle(
        "CarFuzzBody",
        parent=styles["BodyText"],
        fontName="STSong-Light",
        fontSize=9.5,
        leading=14,
        spaceAfter=4,
    )

    story: list[Any] = [Paragraph(REPORT_TITLE, title_style)]
    for index, section in enumerate(sections):
        if index == 1:
            story.append(PageBreak())
        story.append(Paragraph(section.title, section_style))
        table_rows = [[Paragraph(line, body_style)] for line in section.lines]
        table = Table(table_rows, colWidths=[180 * mm])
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
        title=REPORT_TITLE,
    )
    doc.build(story)


def _write_basic_cjk_pdf(path: Path, sections: list[ReportSection]) -> None:
    pages = _paginate_lines(_flatten_lines(sections), max_lines=36)
    objects: list[bytes] = []
    page_object_ids: list[int] = []

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"<< /Type /Pages /Kids [] /Count 0 >>")
    objects.append(
        b"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light "
        b"/Encoding /UniGB-UCS2-H /DescendantFonts [4 0 R] >>"
    )
    objects.append(
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light "
        b"/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 2 >> /DW 1000 >>"
    )

    for page_lines in pages:
        content_object_id = len(objects) + 1
        page_object_id = content_object_id + 1
        page_object_ids.append(page_object_id)
        objects.append(_content_stream(page_lines))
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {content_object_id} 0 R >>"
            ).encode("ascii")
        )

    kids = " ".join(f"{object_id} 0 R" for object_id in page_object_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_object_ids)} >>".encode("ascii")

    _write_pdf_objects(path, objects)


def _flatten_lines(sections: list[ReportSection]) -> list[tuple[str, int]]:
    lines: list[tuple[str, int]] = [(REPORT_TITLE, 18), ("", 10)]
    for section in sections:
        lines.append((section.title, 13))
        for line in section.lines:
            for wrapped in _wrap_line(line, width=44):
                lines.append((wrapped, 9))
        lines.append(("", 9))
    return lines


def _paginate_lines(lines: list[tuple[str, int]], *, max_lines: int) -> list[list[tuple[str, int]]]:
    pages: list[list[tuple[str, int]]] = []
    current: list[tuple[str, int]] = []
    for line in lines:
        if len(current) >= max_lines:
            pages.append(current)
            current = []
        current.append(line)
    if current:
        pages.append(current)
    return pages or [[(REPORT_TITLE, 18)]]


def _wrap_line(line: str, *, width: int) -> list[str]:
    if not line:
        return [""]
    chunks: list[str] = []
    current = line
    while len(current) > width:
        chunks.append(current[:width])
        current = "  " + current[width:]
    chunks.append(current)
    return chunks


def _content_stream(lines: list[tuple[str, int]]) -> bytes:
    commands = ["BT", "50 792 Td"]
    previous_size = 10
    for index, (line, size) in enumerate(lines):
        if index:
            commands.append(f"0 -{max(previous_size + 5, 14)} Td")
        commands.append(f"/F1 {size} Tf")
        commands.append(f"<{line.encode('utf-16-be').hex().upper()}> Tj")
        previous_size = size
    commands.append("ET")
    payload = "\n".join(commands).encode("ascii")
    return b"<< /Length " + str(len(payload)).encode("ascii") + b" >>\nstream\n" + payload + b"\nendstream"


def _write_pdf_objects(path: Path, objects: list[bytes]) -> None:
    offsets: list[int] = [0]
    payload = bytearray(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
    for object_id, body in enumerate(objects, start=1):
        offsets.append(len(payload))
        payload.extend(f"{object_id} 0 obj\n".encode("ascii"))
        payload.extend(body)
        payload.extend(b"\nendobj\n")
    xref_offset = len(payload)
    payload.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    payload.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        payload.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    payload.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    path.write_bytes(bytes(payload))
