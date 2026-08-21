"""
Phase 10: PDF Reporting.

Builds a professional security assessment PDF from data that is already in
the database (the current snapshot + findings + score) — this module never
runs a fresh scan and never fabricates figures; it renders what was found.
"""
import datetime as dt
import io

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether,
)
from sqlalchemy.orm import Session

from app.models.ad_objects import ADPrincipal, ADGroup, Domain
from app.models.findings import Finding, Severity, FindingStatus, Category
from app.services.security_score import compute_security_score
from app.services.attack_path import run_attack_path_analysis

SEVERITY_COLOR = {
    Severity.CRITICAL: colors.HexColor("#B03030"),
    Severity.HIGH: colors.HexColor("#C97A2E"),
    Severity.MEDIUM: colors.HexColor("#B39A1E"),
    Severity.LOW: colors.HexColor("#6C7690"),
}
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
OPEN_STATUSES = [FindingStatus.OPEN, FindingStatus.IN_REVIEW]


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle(name="ReportTitle", fontSize=22, leading=26, spaceAfter=6,
                           fontName="Helvetica-Bold"))
    ss.add(ParagraphStyle(name="ReportSubtitle", fontSize=11, textColor=colors.HexColor("#555555"),
                           spaceAfter=18))
    ss.add(ParagraphStyle(name="SectionHeading", fontSize=15, fontName="Helvetica-Bold",
                           spaceBefore=18, spaceAfter=8, textColor=colors.HexColor("#1A1A1A")))
    ss.add(ParagraphStyle(name="SubHeading", fontSize=11.5, fontName="Helvetica-Bold",
                           spaceBefore=4, spaceAfter=2))
    ss.add(ParagraphStyle(name="Body", fontSize=9.5, leading=13.5))
    ss.add(ParagraphStyle(name="BodyMuted", fontSize=9, leading=13, textColor=colors.HexColor("#666666")))
    return ss


def _finding_block(f: Finding, styles):
    sev_color = SEVERITY_COLOR[f.severity]
    header = Table(
        [[Paragraph(f"<b>{f.severity.value}</b>", ParagraphStyle(
            "sev", fontSize=9, textColor=colors.white, fontName="Helvetica-Bold")),
          Paragraph(f"<b>{f.title}</b>", styles["SubHeading"])]],
        colWidths=[0.75 * inch, 5.6 * inch],
    )
    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), sev_color),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (0, 0), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (1, 0), (1, 0), 8),
    ]))
    rows = [
        header,
        Paragraph(f"<b>Affected object:</b> {f.affected_object_name}", styles["Body"]),
        Paragraph(f"<b>Evidence:</b> {f.evidence}", styles["Body"]),
        Paragraph(f"<b>Why it matters:</b> {f.risk_explanation}", styles["Body"]),
        Paragraph(f"<b>Business impact:</b> {f.business_impact}", styles["Body"]),
        Paragraph(f"<b>Recommendation:</b> {f.recommendation}", styles["Body"]),
        Paragraph(
            f"Status: {f.status.value} &nbsp;|&nbsp; First detected: "
            f"{f.first_detected_at.strftime('%Y-%m-%d')} &nbsp;|&nbsp; "
            f"Last detected: {f.last_detected_at.strftime('%Y-%m-%d')}",
            styles["BodyMuted"],
        ),
        Spacer(1, 10),
    ]
    return KeepTogether(rows)


def generate_report_pdf(db: Session, generated_by: str) -> bytes:
    styles = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=0.7 * inch, bottomMargin=0.7 * inch,
                             leftMargin=0.75 * inch, rightMargin=0.75 * inch)
    story = []

    domain = db.query(Domain).first()
    score = compute_security_score(db)
    now = dt.datetime.utcnow()

    all_findings = db.query(Finding).order_by(Finding.severity.asc()).all()
    open_findings = [f for f in all_findings if f.status in OPEN_STATUSES]
    by_sev = {s: [f for f in open_findings if f.severity == s] for s in SEVERITY_ORDER}

    total_users = db.query(ADPrincipal).filter_by(object_type="user").count()
    total_computers = db.query(ADPrincipal).filter_by(object_type="computer").count()
    total_svc = db.query(ADPrincipal).filter_by(object_type="service_account").count()
    total_groups = db.query(ADGroup).count()
    priv_groups = db.query(ADGroup).filter_by(is_privileged_builtin=True).count()

    _summary, paths = run_attack_path_analysis(db)
    db.rollback()  # attack-path analysis writes findings; report generation must stay read-only overall

    # ---------- Cover / executive summary ----------
    story.append(Paragraph("Active Directory Security Assessment Report", styles["ReportTitle"]))
    story.append(Paragraph(
        f"Domain: {domain.name if domain else 'N/A'} &nbsp;&nbsp;|&nbsp;&nbsp; "
        f"Generated: {now.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;&nbsp;|&nbsp;&nbsp; "
        f"Generated by: {generated_by}",
        styles["ReportSubtitle"],
    ))

    story.append(Paragraph("Executive summary", styles["SectionHeading"]))
    story.append(Paragraph(
        f"This assessment identified <b>{len(open_findings)}</b> open finding(s) across the "
        f"{domain.name if domain else 'assessed'} domain, yielding a security score of "
        f"<b>{score['score']}/100</b>. Of these, <b>{len(by_sev[Severity.CRITICAL])}</b> are "
        f"rated CRITICAL and <b>{len(by_sev[Severity.HIGH])}</b> are rated HIGH — these should "
        "be prioritized for remediation. This is a read-only defensive assessment; no changes "
        "were made to the directory during collection.",
        styles["Body"],
    ))

    story.append(Paragraph("Assessment scope", styles["SectionHeading"]))
    scope_table = Table([
        ["Domain", domain.name if domain else "N/A"],
        ["Functional level", domain.functional_level if domain else "N/A"],
        ["Users", str(total_users)],
        ["Computers", str(total_computers)],
        ["Service accounts", str(total_svc)],
        ["Groups (incl. privileged)", f"{total_groups} ({priv_groups} privileged built-in)"],
        ["Last enumerated", domain.last_enumerated_at.strftime("%Y-%m-%d %H:%M UTC")
         if domain and domain.last_enumerated_at else "N/A"],
        ["Collection method", "Read-only (mock AD source)"],
    ], colWidths=[2.2 * inch, 3.8 * inch])
    scope_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -2), 0.5, colors.HexColor("#DDDDDD")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
    ]))
    story.append(scope_table)

    # ---------- Security score ----------
    story.append(Paragraph("Security score", styles["SectionHeading"]))
    story.append(Paragraph(f"<b>{score['score']} / {score['max_score']}</b>", ParagraphStyle(
        "scoreBig", fontSize=28, leading=34, spaceAfter=8, fontName="Helvetica-Bold",
        textColor=colors.HexColor("#B03030") if score["score"] < 50 else
        colors.HexColor("#C97A2E") if score["score"] < 75 else colors.HexColor("#2E8B57"))))
    for reason in score["reasons"]:
        story.append(Paragraph(f"&#8226; {reason}", styles["Body"]))

    # ---------- Findings by severity ----------
    story.append(Paragraph("Findings summary", styles["SectionHeading"]))
    sev_table_data = [["Severity", "Open findings"]] + [
        [s.value, str(len(by_sev[s]))] for s in SEVERITY_ORDER
    ]
    sev_table = Table(sev_table_data, colWidths=[2 * inch, 2 * inch])
    sev_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEEEEE")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(sev_table)
    story.append(PageBreak())

    # ---------- Detailed findings, grouped by severity ----------
    for sev in SEVERITY_ORDER:
        findings = by_sev[sev]
        if not findings:
            continue
        story.append(Paragraph(f"{sev.value} findings ({len(findings)})", styles["SectionHeading"]))
        for f in findings:
            story.append(_finding_block(f, styles))

    # ---------- Attack paths ----------
    if paths:
        story.append(PageBreak())
        story.append(Paragraph(f"Attack paths ({len(paths)})", styles["SectionHeading"]))
        story.append(Paragraph(
            "Multi-hop chains of group membership and/or permissions connecting a "
            "non-privileged identity to a Tier-0 privileged group. Analysis only — "
            "no path was exploited.", styles["BodyMuted"],
        ))
        for p in sorted(paths, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[x["risk"]])[:25]:
            chain = " \u2192 ".join([p["start_label"]] + [h["to_label"] for h in p["hops"]])
            story.append(Paragraph(f"<b>[{p['risk']}]</b> {chain}", styles["Body"]))
        story.append(Spacer(1, 4))

    # ---------- Remediation priorities ----------
    story.append(PageBreak())
    story.append(Paragraph("Remediation priorities", styles["SectionHeading"]))
    priority_findings = by_sev[Severity.CRITICAL] + by_sev[Severity.HIGH]
    if priority_findings:
        for i, f in enumerate(priority_findings[:15], start=1):
            story.append(Paragraph(f"{i}. [{f.severity.value}] {f.recommendation}", styles["Body"]))
    else:
        story.append(Paragraph("No CRITICAL or HIGH findings are currently open.", styles["Body"]))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        f"Report generated by the AD Security Assessment Toolkit on "
        f"{now.strftime('%Y-%m-%d %H:%M UTC')}. Findings reflect the most recent enumeration "
        "pass and are not automatically re-verified at report time.",
        styles["BodyMuted"],
    ))

    doc.build(story)
    return buf.getvalue()
