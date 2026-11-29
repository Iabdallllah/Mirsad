"""Clean light-print PDF report generator using ReportLab.

Visual & honesty rules (design.md §6.15, AGENTS.md §3 & §7):
- Light print theme: white background, Dark Navy (#0F1523) and Deep Purple
  (#4A289A) headings/headers, Dark Slate (#1E293B) body text, NO Neon Cyan text.
- Strictly honest: includes full CoverageReceipt (scanned, skipped with reasons,
  capped, failed), clearly separates Confirmed vs. Suspected findings, never
  fabricates scores or remediation claims.
- Every rendered string passes through ``sanitize_text`` before PDF output.
"""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from typing import Any, cast
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.sanitizer import sanitize_data, sanitize_text

from .context import ReportContext, ReportFinding

_NAVY = colors.HexColor("#0F1523")
_PURPLE = colors.HexColor("#4A289A")
_SLATE = colors.HexColor("#1E293B")
_MUTED = colors.HexColor("#475569")
_SURFACE = colors.HexColor("#F8FAFC")
_SURFACE_ALT = colors.HexColor("#F1F5F9")
_BORDER = colors.HexColor("#CBD5E1")
_WHITE = colors.white

_SEVERITY_COLOR: dict[str, colors.Color] = {
    "critical": colors.HexColor("#9F1239"),
    "high": colors.HexColor("#9A3412"),
    "medium": colors.HexColor("#854D0E"),
    "low": colors.HexColor("#166534"),
}

_UNICODE_ASCII_MAP = str.maketrans(
    {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\u2264": "<=",
        "\u2265": ">=",
        "\u00a0": " ",
    }
)


def _normalize_pdf_str(value: str) -> str:
    sanitized = sanitize_text(value).translate(_UNICODE_ASCII_MAP)
    cleaned_chars: list[str] = []
    for ch in sanitized:
        code = ord(ch)
        if ch in {"\n", "\t"} or (32 <= code <= 126) or (160 <= code <= 255):
            cleaned_chars.append(ch)
        elif code > 255:
            cleaned_chars.append("?")
    return "".join(cleaned_chars)


def _safe_xml(value: str) -> str:
    return xml_escape(_normalize_pdf_str(value))


def _fmt_utc(dt: datetime | None) -> str:
    if dt is None:
        return "N/A"
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


class _FooterCanvas(pdf_canvas.Canvas):
    def __init__(
        self,
        *args: Any,
        report_id: str,
        generated_utc: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._report_id = report_id
        self._generated_utc = generated_utc
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 - ReportLab API override
        self._saved_page_states.append(dict(self.__dict__))
        cast(Any, self)._startPage()

    def save(self) -> None:
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, total_pages: int) -> None:
        page_num = self.getPageNumber()
        width, _ = letter
        self.saveState()
        self.setStrokeColor(_BORDER)
        self.setLineWidth(0.5)
        self.line(0.6 * inch, 0.52 * inch, width - 0.6 * inch, 0.52 * inch)
        self.setFillColor(_MUTED)
        self.setFont("Helvetica", 8)
        self.drawString(
            0.6 * inch,
            0.36 * inch,
            _normalize_pdf_str(
                f"MIRSAD  |  Report {self._report_id}  |  Generated {self._generated_utc}"
            ),
        )
        self.drawRightString(
            width - 0.6 * inch,
            0.36 * inch,
            f"Page {page_num} of {total_pages}",
        )
        self.restoreState()


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "brand": ParagraphStyle(
            "MirsadBrand",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10,
            textColor=_PURPLE,
            spaceAfter=2,
        ),
        "title": ParagraphStyle(
            "MirsadTitle",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=_NAVY,
            spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "MirsadSubtitle",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=_MUTED,
            spaceAfter=10,
        ),
        "h2": ParagraphStyle(
            "MirsadH2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=_NAVY,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h3": ParagraphStyle(
            "MirsadH3",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=10.5,
            leading=14,
            textColor=_PURPLE,
            spaceBefore=8,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "MirsadBody",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=_SLATE,
            wordWrap="CJK",
        ),
        "body_bold": ParagraphStyle(
            "MirsadBodyBold",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=13,
            textColor=_NAVY,
            wordWrap="CJK",
        ),
        "muted": ParagraphStyle(
            "MirsadMuted",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=_MUTED,
            wordWrap="CJK",
        ),
        "mono": ParagraphStyle(
            "MirsadMono",
            parent=base["Code"],
            fontName="Courier",
            fontSize=7.8,
            leading=10.5,
            textColor=_SLATE,
            backColor=_SURFACE,
            wordWrap="CJK",
        ),
        "callout": ParagraphStyle(
            "MirsadCallout",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=_NAVY,
            wordWrap="CJK",
        ),
    }


def _styled_table(
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    header_bg: colors.Color = _NAVY,
) -> Table:
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), header_bg),
                ("TEXTCOLOR", (0, 0), (-1, 0), _WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                ("TOPPADDING", (0, 0), (-1, 0), 6),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, _SURFACE]),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 1), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
            ]
        )
    )
    return tbl


def _callout_box(text: str, *, border_color: colors.Color, st: dict[str, ParagraphStyle]) -> Table:
    tbl = Table([[Paragraph(_safe_xml(text), st["callout"])]], colWidths=[7.3 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _SURFACE_ALT),
                ("LINEBEFORE", (0, 0), (0, -1), 3, border_color),
                ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return tbl


def _finding_block(
    finding: ReportFinding,
    *,
    index: int,
    st: dict[str, ParagraphStyle],
) -> list[Any]:
    sev_color = _SEVERITY_COLOR.get(finding.severity, _NAVY)
    sev_hex = sev_color.hexval().replace("0x", "#")
    conf_label = (
        "Confirmed"
        if finding.confidence == "confirmed"
        else "Suspected (Informational - not scored)"
    )
    endpoint = (
        f"{finding.http_method or 'GET'} {finding.endpoint_path}"
        if finding.endpoint_path
        else "/"
    )

    header_html = (
        f'<font color="{sev_hex}"><b>[{_safe_xml(finding.severity.upper())}]</b></font> '
        f"{index}. {_safe_xml(finding.title)}"
    )
    rows: list[list[Any]] = [
        [Paragraph(header_html, st["body_bold"]), Paragraph(_safe_xml(conf_label), st["body"])],
        [
            Paragraph(f"<b>Endpoint:</b> {_safe_xml(endpoint)}", st["body"]),
            Paragraph(
                f"<b>Status:</b> {_safe_xml(finding.status)}  |  "
                f"<b>OWASP:</b> {_safe_xml(finding.owasp_category or 'N/A')}",
                st["body"],
            ),
        ],
        [
            Paragraph(
                f"<b>Parameter:</b> {_safe_xml(finding.parameter or 'N/A')}",
                st["body"],
            ),
            Paragraph(
                f"<b>Fingerprint:</b> {_safe_xml(finding.fingerprint)}",
                st["muted"],
            ),
        ],
    ]
    if finding.description:
        rows.append(
            [
                Paragraph(
                    f"<b>Description:</b> {_safe_xml(finding.description)}",
                    st["body"],
                ),
                "",
            ]
        )
    if finding.impact:
        rows.append(
            [
                Paragraph(f"<b>Impact:</b> {_safe_xml(finding.impact)}", st["body"]),
                "",
            ]
        )

    evidence_obj = sanitize_data(finding.evidence or {})
    evidence_str = json.dumps(evidence_obj, ensure_ascii=True, indent=2, sort_keys=True)
    if len(evidence_str) > 1800:
        evidence_str = evidence_str[:1800] + "\n... [TRUNCATED_IN_PDF]"
    rows.append(
        [
            Paragraph(
                "<b>Sanitized PoC / Evidence:</b><br/>"
                + _safe_xml(evidence_str).replace("\n", "<br/>"),
                st["mono"],
            ),
            "",
        ]
    )

    tbl = Table(rows, colWidths=[3.8 * inch, 3.5 * inch])
    span_cmds: list[Any] = [
        ("BACKGROUND", (0, 0), (-1, 0), _SURFACE_ALT),
        ("BOX", (0, 0), (-1, -1), 0.6, _BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for row_idx in range(3, len(rows)):
        span_cmds.append(("SPAN", (0, row_idx), (1, row_idx)))
    tbl.setStyle(TableStyle(span_cmds))
    return [KeepTogether([tbl, Spacer(1, 8)])]


def render_pdf_report(ctx: ReportContext) -> bytes:
    """Render ``ReportContext`` as a light-print PDF report."""

    buf = io.BytesIO()
    generated_utc = _fmt_utc(ctx.generated_at)
    st = _styles()

    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.72 * inch,
        title=_normalize_pdf_str(f"Mirsad Security Report - {ctx.domain_name}"),
        author="Mirsad Security Scanner",
    )

    story: list[Any] = []
    cov = ctx.coverage

    # 1. Cover / Header
    story.append(Paragraph("MIRSAD SECURITY ASSESSMENT REPORT", st["brand"]))
    story.append(Paragraph(_safe_xml(ctx.domain_name), st["title"]))
    story.append(
        Paragraph(
            _safe_xml(
                "Evidence over assurance -- sanitized findings, honest coverage accounting, "
                "and strict separation of confirmed vs. suspected signals."
            ),
            st["subtitle"],
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.5, color=_PURPLE, spaceAfter=10))

    meta_rows: list[list[Any]] = [
        [
            Paragraph("Field", st["body_bold"]),
            Paragraph("Value", st["body_bold"]),
            Paragraph("Field", st["body_bold"]),
            Paragraph("Value", st["body_bold"]),
        ],
        [
            Paragraph("Report ID", st["body_bold"]),
            Paragraph(_safe_xml(ctx.report_id), st["body"]),
            Paragraph("Scan ID", st["body_bold"]),
            Paragraph(_safe_xml(ctx.scan_id), st["body"]),
        ],
        [
            Paragraph("Environment", st["body_bold"]),
            Paragraph(_safe_xml(ctx.environment.title()), st["body"]),
            Paragraph("Mode / Policy", st["body_bold"]),
            Paragraph(
                _safe_xml(f"{ctx.mode} / {ctx.policy_mode.title()} Mode"),
                st["body"],
            ),
        ],
        [
            Paragraph("Scan Status", st["body_bold"]),
            Paragraph(_safe_xml(ctx.scan_status), st["body"]),
            Paragraph("Trigger", st["body_bold"]),
            Paragraph(_safe_xml(ctx.trigger), st["body"]),
        ],
        [
            Paragraph("Ownership Proof", st["body_bold"]),
            Paragraph(
                _safe_xml(
                    f"{ctx.verification_status} ({ctx.verification_method or 'N/A'})"
                ),
                st["body"],
            ),
            Paragraph("Consent Record", st["body_bold"]),
            Paragraph(
                _safe_xml(
                    f"{ctx.consent_version or 'Missing'} ({_fmt_utc(ctx.consent_at)})"
                ),
                st["body"],
            ),
        ],
        [
            Paragraph("Started (UTC)", st["body_bold"]),
            Paragraph(_fmt_utc(ctx.started_at or ctx.created_at), st["body"]),
            Paragraph("Finished (UTC)", st["body_bold"]),
            Paragraph(_fmt_utc(ctx.finished_at), st["body"]),
        ],
    ]
    story.append(
        _styled_table(
            meta_rows,
            [1.2 * inch, 2.45 * inch, 1.2 * inch, 2.45 * inch],
            header_bg=_NAVY,
        )
    )
    story.append(Spacer(1, 10))

    # 2. Executive Summary
    story.append(Paragraph("1. Executive Summary", st["h2"]))

    score_text = (
        f"{ctx.score_after}/100 (before: {ctx.score_before})"
        if ctx.score_after is not None
        else "Unscored (scores update only after verified remediation and full coverage)"
    )
    sev_counts = {
        sev: sum(1 for item in ctx.confirmed_findings if item.severity == sev)
        for sev in ("critical", "high", "medium", "low")
    }
    summary_rows: list[list[Any]] = [
        [Paragraph("Metric", st["body_bold"]), Paragraph("Outcome", st["body_bold"])],
        [
            Paragraph("Security Score", st["body_bold"]),
            Paragraph(_safe_xml(score_text), st["body"]),
        ],
        [
            Paragraph("Confirmed Issues (Scored)", st["body_bold"]),
            Paragraph(
                _safe_xml(
                    f"{len(ctx.confirmed_findings)} total "
                    f"({sev_counts['critical']} Critical, {sev_counts['high']} High, "
                    f"{sev_counts['medium']} Medium, {sev_counts['low']} Low)"
                ),
                st["body"],
            ),
        ],
        [
            Paragraph("Suspected Signals (Informational)", st["body_bold"]),
            Paragraph(
                _safe_xml(f"{len(ctx.suspected_findings)} informational (not scored)"),
                st["body"],
            ),
        ],
        [
            Paragraph("Coverage Accounting", st["body_bold"]),
            Paragraph(
                _safe_xml(
                    f"{cov.endpoints_scanned}/{cov.endpoints_discovered} scanned, "
                    f"{cov.endpoints_skipped} skipped, {cov.endpoints_capped} capped, "
                    f"{cov.endpoints_failed} failed"
                ),
                st["body"],
            ),
        ],
    ]
    story.append(_styled_table(summary_rows, [2.3 * inch, 5.0 * inch], header_bg=_PURPLE))
    story.append(Spacer(1, 8))

    if len(ctx.confirmed_findings) == 0:
        story.append(
            _callout_box(
                "No vulnerabilities detected within tested scope. "
                "Zero confirmed findings does not imply absolute security -- inspect the "
                "Coverage Receipt below for skipped, auth-gated, capped, or failed endpoints.",
                border_color=_PURPLE,
                st=st,
            )
        )
        story.append(Spacer(1, 8))

    if ctx.diff is not None and ctx.diff.comparison_ready:
        story.append(Paragraph("Scan-to-Scan Comparison Summary", st["h3"]))
        if not ctx.diff.has_baseline or ctx.diff.baseline_scan is None:
            story.append(
                Paragraph(
                    _safe_xml(
                        ctx.diff.honesty_note
                        or "No earlier completed scan is available for baseline comparison."
                    ),
                    st["muted"],
                )
            )
        else:
            s = ctx.diff.summary
            diff_rows: list[list[Any]] = [
                [
                    Paragraph("Baseline Scan", st["body_bold"]),
                    Paragraph("New", st["body_bold"]),
                    Paragraph("Persistent", st["body_bold"]),
                    Paragraph("Verified Fixed", st["body_bold"]),
                    Paragraph("Regression", st["body_bold"]),
                    Paragraph("Not Observed", st["body_bold"]),
                ],
                [
                    Paragraph(_safe_xml(ctx.diff.baseline_scan.id[:12]), st["body"]),
                    Paragraph(str(s.new_count), st["body"]),
                    Paragraph(str(s.persistent_count), st["body"]),
                    Paragraph(str(s.verified_fixed_count), st["body"]),
                    Paragraph(str(s.regression_count), st["body"]),
                    Paragraph(str(s.not_observed_count), st["body"]),
                ],
            ]
            story.append(
                _styled_table(
                    diff_rows,
                    [2.0 * inch, 0.95 * inch, 1.05 * inch, 1.15 * inch, 1.05 * inch, 1.1 * inch],
                )
            )
            if ctx.diff.honesty_note:
                story.append(Spacer(1, 4))
                story.append(Paragraph(_safe_xml(ctx.diff.honesty_note), st["muted"]))
        story.append(Spacer(1, 8))

    # 3. CoverageReceipt Breakdown
    story.append(Paragraph("2. Coverage Receipt", st["h2"]))
    if not cov.raw_present:
        story.append(
            _callout_box(
                f"No Coverage Receipt was recorded for this scan (status: {ctx.scan_status}).",
                border_color=_MUTED,
                st=st,
            )
        )
    else:
        cov_summary_rows: list[list[Any]] = [
            [
                Paragraph("Discovered", st["body_bold"]),
                Paragraph("Scanned", st["body_bold"]),
                Paragraph("Skipped", st["body_bold"]),
                Paragraph("Capped", st["body_bold"]),
                Paragraph("Failed", st["body_bold"]),
                Paragraph("Requests", st["body_bold"]),
                Paragraph("Reachable", st["body_bold"]),
            ],
            [
                Paragraph(str(cov.endpoints_discovered), st["body"]),
                Paragraph(str(cov.endpoints_scanned), st["body"]),
                Paragraph(str(cov.endpoints_skipped), st["body"]),
                Paragraph(str(cov.endpoints_capped), st["body"]),
                Paragraph(str(cov.endpoints_failed), st["body"]),
                Paragraph(f"{cov.requests_used}/{cov.request_budget}", st["body"]),
                Paragraph("Yes" if cov.reachable else "No", st["body"]),
            ],
        ]
        story.append(
            _styled_table(
                cov_summary_rows,
                [
                    1.0 * inch,
                    0.9 * inch,
                    0.9 * inch,
                    0.9 * inch,
                    0.9 * inch,
                    1.4 * inch,
                    1.3 * inch,
                ],
            )
        )
        story.append(Spacer(1, 6))

        if cov.capped:
            story.append(
                _callout_box(
                    "Coverage capped before finishing all discovered endpoints: "
                    f"{cov.cap_reason or 'budget_reached'}.",
                    border_color=_SEVERITY_COLOR["high"],
                    st=st,
                )
            )
            story.append(Spacer(1, 6))

        if cov.skipped_by_reason or cov.refusals_by_reason:
            reason_rows: list[list[Any]] = [
                [
                    Paragraph("Category", st["body_bold"]),
                    Paragraph("Reason Code", st["body_bold"]),
                    Paragraph("Count", st["body_bold"]),
                ]
            ]
            for reason, count in sorted(cov.skipped_by_reason.items()):
                reason_rows.append(
                    [
                        Paragraph("Skipped", st["body"]),
                        Paragraph(_safe_xml(reason), st["body"]),
                        Paragraph(str(count), st["body"]),
                    ]
                )
            for reason, count in sorted(cov.refusals_by_reason.items()):
                reason_rows.append(
                    [
                        Paragraph("Safety Guardrail Refusal", st["body"]),
                        Paragraph(_safe_xml(reason), st["body"]),
                        Paragraph(str(count), st["body"]),
                    ]
                )
            story.append(_styled_table(reason_rows, [2.1 * inch, 4.1 * inch, 1.1 * inch]))
            story.append(Spacer(1, 6))

        if cov.discovery:
            disc_rows: list[list[Any]] = [
                [
                    Paragraph("Source", st["body_bold"]),
                    Paragraph("Path", st["body_bold"]),
                    Paragraph("Status", st["body_bold"]),
                    Paragraph("Detail", st["body_bold"]),
                ]
            ]
            for rec in cov.discovery:
                disc_rows.append(
                    [
                        Paragraph(_safe_xml(rec.kind), st["body"]),
                        Paragraph(_safe_xml(rec.path), st["body"]),
                        Paragraph(_safe_xml(rec.status), st["body"]),
                        Paragraph(_safe_xml(rec.detail or "--"), st["body"]),
                    ]
                )
            story.append(_styled_table(disc_rows, [1.1 * inch, 2.3 * inch, 1.1 * inch, 2.8 * inch]))
            story.append(Spacer(1, 6))

        if cov.entries:
            entry_rows: list[list[Any]] = [
                [
                    Paragraph("Method", st["body_bold"]),
                    Paragraph("Endpoint", st["body_bold"]),
                    Paragraph("Outcome", st["body_bold"]),
                    Paragraph("Reason / HTTP", st["body_bold"]),
                    Paragraph("Tests", st["body_bold"]),
                    Paragraph("Findings", st["body_bold"]),
                ]
            ]
            for entry in cov.entries:
                reason_or_status = (
                    entry.reason
                    if entry.reason
                    else (f"HTTP {entry.status_code}" if entry.status_code is not None else "--")
                )
                entry_rows.append(
                    [
                        Paragraph(_safe_xml(entry.method), st["body"]),
                        Paragraph(_safe_xml(entry.path), st["body"]),
                        Paragraph(_safe_xml(entry.outcome), st["body"]),
                        Paragraph(_safe_xml(reason_or_status), st["body"]),
                        Paragraph(str(entry.tests_run), st["body"]),
                        Paragraph(str(entry.findings), st["body"]),
                    ]
                )
            story.append(
                _styled_table(
                    entry_rows,
                    [0.75 * inch, 2.45 * inch, 0.9 * inch, 1.8 * inch, 0.65 * inch, 0.75 * inch],
                )
            )
            story.append(Spacer(1, 6))

        if cov.notes:
            story.append(Paragraph("Coverage Notes", st["h3"]))
            for note in cov.notes:
                story.append(Paragraph(_safe_xml(f"* {note}"), st["muted"]))

    story.append(Spacer(1, 10))

    # 4. Confirmed Findings
    story.append(
        Paragraph(f"3. Confirmed Findings ({len(ctx.confirmed_findings)})", st["h2"])
    )
    if not ctx.confirmed_findings:
        story.append(
            Paragraph("No confirmed findings were recorded in this scan episode.", st["muted"])
        )
    else:
        for idx, finding in enumerate(ctx.confirmed_findings, start=1):
            story.extend(_finding_block(finding, index=idx, st=st))

    # 5. Suspected Findings (Informational — not scored)
    story.append(
        Paragraph(
            f"4. Suspected Findings - Informational ({len(ctx.suspected_findings)})",
            st["h2"],
        )
    )
    story.append(
        _callout_box(
            "Informational only -- not scored and not eligible for automatic remediation PRs. "
            "Suspected findings require manual review or multi-identity staging verification.",
            border_color=_MUTED,
            st=st,
        )
    )
    story.append(Spacer(1, 6))
    if not ctx.suspected_findings:
        story.append(
            Paragraph("No suspected informational signals were recorded in this scan.", st["muted"])
        )
    else:
        for idx, finding in enumerate(ctx.suspected_findings, start=1):
            story.extend(_finding_block(finding, index=idx, st=st))

    # 6. Episode Timeline & Appendix
    story.append(Paragraph("5. Episode Timeline & Methodology Appendix", st["h2"]))
    ratio_str = (
        f"{round(ctx.deterministic_ratio * 100)}%"
        if ctx.deterministic_ratio is not None
        else "N/A"
    )
    story.append(
        Paragraph(
            _safe_xml(
                f"Telemetry: {ctx.llm_calls} LLM call(s), {ctx.llm_tokens} token(s), "
                f"deterministic ratio {ratio_str}. "
                "Policy: Safe Mode permits non-mutating GET/HEAD/OPTIONS probes (<= 2 req/s); "
                "Deep Mode permits active non-destructive staging probes (<= 10 req/s). "
                "All outbound requests pass through DNS/IP SSRF egress checks and PII redaction."
            ),
            st["body"],
        )
    )
    story.append(Spacer(1, 6))

    if ctx.events:
        ev_rows: list[list[Any]] = [
            [
                Paragraph("Timestamp (UTC)", st["body_bold"]),
                Paragraph("Phase", st["body_bold"]),
                Paragraph("Level", st["body_bold"]),
                Paragraph("Message", st["body_bold"]),
            ]
        ]
        for ev in ctx.events:
            ev_rows.append(
                [
                    Paragraph(_fmt_utc(ev.created_at), st["muted"]),
                    Paragraph(_safe_xml(ev.phase or "scan"), st["body"]),
                    Paragraph(_safe_xml(ev.level.upper()), st["body"]),
                    Paragraph(_safe_xml(ev.message), st["body"]),
                ]
            )
        story.append(
            _styled_table(ev_rows, [1.65 * inch, 1.45 * inch, 0.7 * inch, 3.5 * inch])
        )

    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _FooterCanvas(
            *args,
            report_id=ctx.report_id,
            generated_utc=generated_utc,
            **kwargs,
        ),
    )
    return buf.getvalue()
