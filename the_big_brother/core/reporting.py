"""Case report renderer (Markdown, HTML, JSON, CSV).

No external templating or PDF dependency in this slice. The same evidence
bundle feeds the API, CLI and future web report view.
"""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

from .models import now_iso
from .storage import CaseStore

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def build_bundle(store: CaseStore, case_id: str) -> Dict[str, Any]:
    case = store.get_case(case_id)
    if not case:
        raise KeyError(case_id)
    runs = store.list_runs(case_id)
    findings = store.list_findings(case_id)
    iocs = store.list_iocs(case_id)
    graph = store.get_graph(case_id)
    notes = store.list_notes(case_id)
    core_bundle = {
        "case": case,
        "runs": runs,
        "findings": findings,
        "iocs": iocs,
        "graph": graph,
        "notes": notes,
        "severity_counts": _severity_counts(findings),
        "max_risk_score": max([int(run.get("risk_score") or 0) for run in runs] or [0]),
    }
    seal = hashlib.sha256(
        json.dumps(core_bundle, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    core_bundle["generated_at"] = now_iso()
    core_bundle["seal_sha256"] = seal
    core_bundle["classification"] = "CONFIDENTIAL // TACTICAL OSINT REPORT"
    return core_bundle


def _md_cell(value: Any, limit: int = 120) -> str:
    text = str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()
    return text[:limit]


def render_markdown(bundle: Dict[str, Any]) -> str:
    case = bundle["case"]
    counts = bundle["severity_counts"]
    lines: List[str] = []
    lines.append(f"# {case.get('name', 'Untitled case')}")
    lines.append("")
    lines.append("**Classification:** CONFIDENTIAL // TACTICAL OSINT REPORT  ")
    lines.append(f"**Case ID:** `{case.get('id', '')}`  ")
    if case.get("target"):
        lines.append(f"**Target:** `{case.get('target')}`  ")
    lines.append(f"**Generated:** {bundle['generated_at']}  ")
    lines.append(f"**Evidence seal (SHA-256):** `{bundle['seal_sha256']}`")
    lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    lines.append(
        f"- Runs: **{len(bundle['runs'])}**  |  Entities: **{bundle['graph']['node_count']}**  "
        f"|  Edges: **{bundle['graph']['edge_count']}**  |  IOCs: **{len(bundle['iocs'])}**"
    )
    lines.append(
        "- Findings: "
        + "  ".join(f"**{severity.upper()} {counts.get(severity, 0)}**" for severity in SEVERITY_ORDER)
    )
    lines.append(f"- Highest run risk: **{bundle['max_risk_score']}/100**")
    lines.append("")

    if bundle["findings"]:
        lines.append("## Findings")
        lines.append("")
        lines.append("| Severity | Title | Tool | Recommendation |")
        lines.append("|---|---|---|---|")
        for finding in bundle["findings"][:100]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(finding.get("severity", "")).upper(),
                        _md_cell(finding.get("title", "")),
                        _md_cell(finding.get("tool", "")),
                        _md_cell(finding.get("recommendation", ""), 200),
                    ]
                )
                + " |"
            )
        lines.append("")

    if bundle["iocs"]:
        lines.append("## Indicators")
        lines.append("")
        lines.append("| Type | Value | Confidence |")
        lines.append("|---|---|---|")
        for ioc in bundle["iocs"][:200]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(ioc.get("type", "")),
                        _md_cell(ioc.get("value", ""), 200),
                        f"{float(ioc.get('confidence') or 0):.2f}",
                    ]
                )
                + " |"
            )
        lines.append("")

    if bundle["runs"]:
        lines.append("## Runs")
        lines.append("")
        lines.append("| Run | Tool | Status | Risk | Target |")
        lines.append("|---|---|---|---|---|")
        for run in bundle["runs"]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(run.get("id", "")),
                        _md_cell(run.get("tool", "")),
                        _md_cell(run.get("status", "")),
                        str(run.get("risk_score", 0)),
                        _md_cell(run.get("target", ""), 160),
                    ]
                )
                + " |"
            )
        lines.append("")

    if bundle["notes"]:
        lines.append("## Analyst notes")
        lines.append("")
        for note in bundle["notes"]:
            lines.append(f"- **{note.get('created_at', '')}** — {note.get('body', '')}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "Generated by The Big Brother VX.2. Findings are leads, not proof; "
        "validate before acting. Use only on targets you are authorised to assess."
    )
    lines.append("")
    return "\n".join(lines)


def render_json(bundle: Dict[str, Any]) -> str:
    return json.dumps(bundle, indent=2, ensure_ascii=False, default=str)


def render_html(bundle: Dict[str, Any]) -> str:
    case = bundle["case"]
    counts = bundle["severity_counts"]

    def esc(value: Any) -> str:
        return html.escape(str(value if value is not None else ""))

    finding_rows = "".join(
        f"<tr><td class='sev {esc(finding.get('severity', 'info'))}'>{esc(finding.get('severity', '')).upper()}</td>"
        f"<td>{esc(finding.get('title', ''))}</td>"
        f"<td><code>{esc(finding.get('tool', ''))}</code></td>"
        f"<td>{esc(finding.get('recommendation', ''))}</td></tr>"
        for finding in bundle["findings"][:200]
    )
    ioc_rows = "".join(
        f"<tr><td>{esc(ioc.get('type', ''))}</td><td><code>{esc(ioc.get('value', ''))}</code></td>"
        f"<td>{float(ioc.get('confidence') or 0):.2f}</td></tr>"
        for ioc in bundle["iocs"][:300]
    )
    run_rows = "".join(
        f"<tr><td><code>{esc(run.get('id', ''))}</code></td><td>{esc(run.get('tool', ''))}</td>"
        f"<td>{esc(run.get('status', ''))}</td><td>{int(run.get('risk_score') or 0)}</td>"
        f"<td>{esc(run.get('target', ''))}</td></tr>"
        for run in bundle["runs"]
    )
    notes_html = "".join(
        f"<li><strong>{esc(note.get('created_at', ''))}</strong> — {esc(note.get('body', ''))}</li>"
        for note in bundle["notes"]
    )
    severity_chips = "".join(
        f"<span class='chip {severity}'>{severity.upper()} {counts.get(severity, 0)}</span>"
        for severity in SEVERITY_ORDER
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(case.get('name', 'Case report'))} — The Big Brother</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin: 0; padding: 40px; background: #07090c; color: #e8eef5;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; }}
h1 {{ font-size: 30px; margin: 0 0 6px; }}
h2 {{ margin-top: 34px; border-bottom: 1px solid #1d2833; padding-bottom: 8px; }}
.meta {{ color: #8fa3b8; font-size: 13px; line-height: 1.7; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #7ee7d5; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #16212c; vertical-align: top; }}
th {{ color: #9db0c4; font-weight: 600; }}
.chip {{ display: inline-block; padding: 4px 8px; border-radius: 999px; margin-right: 6px;
  font-size: 11px; letter-spacing: .04em; background: #14202b; }}
.critical {{ color: #ff6b6b; }} .high {{ color: #ff9f6b; }}
.medium {{ color: #e8c87a; }} .low {{ color: #6bd5ff; }} .info {{ color: #9db0c4; }}
.footer {{ margin-top: 40px; color: #6f8499; font-size: 12px; }}
</style>
</head>
<body>
<h1>{esc(case.get('name', 'Untitled case'))}</h1>
<div class="meta">
  CONFIDENTIAL // TACTICAL OSINT REPORT<br>
  Case: <code>{esc(case.get('id', ''))}</code>
  {(' &nbsp; Target: <code>' + esc(case.get('target')) + '</code>') if case.get('target') else ''}<br>
  Generated: {esc(bundle['generated_at'])}<br>
  Evidence seal: <code>{esc(bundle['seal_sha256'])}</code>
</div>
<h2>Executive summary</h2>
<div>{severity_chips}</div>
<p class="meta">Runs: {len(bundle['runs'])} &nbsp; Entities: {bundle['graph']['node_count']} &nbsp;
Edges: {bundle['graph']['edge_count']} &nbsp; IOCs: {len(bundle['iocs'])} &nbsp;
Highest run risk: {bundle['max_risk_score']}/100</p>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>Tool</th><th>Recommendation</th></tr></thead>
<tbody>{finding_rows or '<tr><td colspan="4">No findings.</td></tr>'}</tbody></table>
<h2>Indicators</h2>
<table><thead><tr><th>Type</th><th>Value</th><th>Confidence</th></tr></thead>
<tbody>{ioc_rows or '<tr><td colspan="3">No indicators.</td></tr>'}</tbody></table>
<h2>Runs</h2>
<table><thead><tr><th>Run</th><th>Tool</th><th>Status</th><th>Risk</th><th>Target</th></tr></thead>
<tbody>{run_rows or '<tr><td colspan="5">No runs.</td></tr>'}</tbody></table>
<h2>Analyst notes</h2>
<ul>{notes_html or '<li>No notes.</li>'}</ul>
<p class="footer">Generated by The Big Brother VX.2. Findings are leads, not proof;
validate before acting. Use only on targets you are authorised to assess.</p>
</body>
</html>"""


def render_csv(bundle: Dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["severity", "title", "tool", "target", "recommendation", "confidence"])
    for finding in bundle["findings"]:
        writer.writerow(
            [
                finding.get("severity", ""),
                finding.get("title", ""),
                finding.get("tool", ""),
                finding.get("target", ""),
                finding.get("recommendation", ""),
                finding.get("confidence", 0),
            ]
        )
    return output.getvalue()


def _stix_id(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, f'the-big-brother:{kind}:{value}')}"


def _stix_pattern(ioc: Dict[str, Any]) -> Optional[str]:
    ioc_type = str(ioc.get("type", "")).lower()
    value = str(ioc.get("value", "")).replace("'", "\\'")
    if not value:
        return None
    if ioc_type in ("ip", "ipv4", "ipv4-addr"):
        return f"[ipv4-addr:value = '{value}']"
    if ioc_type in ("ipv6", "ipv6-addr"):
        return f"[ipv6-addr:value = '{value}']"
    if ioc_type in ("domain", "domain-name", "hostname"):
        return f"[domain-name:value = '{value}']"
    if ioc_type in ("url", "uri"):
        return f"[url:value = '{value}']"
    if ioc_type in ("email", "email-addr"):
        return f"[email-addr:value = '{value}']"
    if ioc_type == "hash_md5":
        return f"[file:hashes.MD5 = '{value}']"
    if ioc_type == "hash_sha1":
        return f"[file:hashes.'SHA-1' = '{value}']"
    if ioc_type == "hash_sha256":
        return f"[file:hashes.'SHA-256' = '{value}']"
    if ioc_type == "cve":
        return f"[vulnerability:name = '{value}']"
    if ioc_type in ("wallet_btc", "wallet_evm", "wallet"):
        return f"[x-wallet-address:value = '{value}']"
    return None


def render_stix(bundle: Dict[str, Any]) -> str:
    generated = bundle.get("generated_at", now_iso())
    identity_id = _stix_id("identity", "the-big-brother")
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": generated,
        "modified": generated,
        "name": "The Big Brother",
        "identity_class": "system",
    }
    objects: List[Dict[str, Any]] = [identity]
    indicator_ids: List[str] = []
    for ioc in bundle.get("iocs", []):
        pattern = _stix_pattern(ioc)
        if not pattern:
            continue
        indicator_id = _stix_id("indicator", f"{ioc.get('type')}:{ioc.get('value')}")
        indicator_ids.append(indicator_id)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": generated,
                "modified": generated,
                "created_by_ref": identity_id,
                "name": str(ioc.get("value", "")),
                "description": f"Extracted by The Big Brother ({ioc.get('type', 'unknown')}).",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": generated,
                "labels": [str(ioc.get("type", "unknown"))],
                "confidence": int(round(float(ioc.get("confidence") or 0) * 100)),
            }
        )
    case = bundle.get("case", {})
    report_id = _stix_id("report", str(case.get("id", "case")))
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": generated,
            "modified": generated,
            "created_by_ref": identity_id,
            "name": str(case.get("name", "Case report")),
            "description": (
                f"OSINT case {case.get('id', '')} for target {case.get('target', '')}. "
                f"Seal: {bundle.get('seal_sha256', '')}"
            ),
            "published": generated,
            "report_types": ["threat-report"],
            "object_refs": indicator_ids,
            "labels": ["osint", "reconnaissance"],
        }
    )
    bundle_id = _stix_id("bundle", str(case.get("id", "case")))
    return json.dumps(
        {
            "type": "bundle",
            "id": bundle_id,
            "spec_version": "2.1",
            "objects": objects,
        },
        indent=2,
        ensure_ascii=False,
    )


MISP_TYPE_MAP = {
    "ip": ("ip-dst", "Network activity"),
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "hostname": ("hostname", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email-src", "Payload delivery"),
    "hash_md5": ("md5", "Payload delivery"),
    "hash_sha1": ("sha1", "Payload delivery"),
    "hash_sha256": ("sha256", "Payload delivery"),
    "cve": ("vulnerability", "External analysis"),
    "wallet_btc": ("btc", "Financial fraud"),
    "wallet_evm": ("text", "Financial fraud"),
    "asn": ("AS", "Network activity"),
    "onion": ("domain", "Network activity"),
}


def render_misp(bundle: Dict[str, Any]) -> str:
    case = bundle.get("case", {})
    generated = bundle.get("generated_at", now_iso())
    attributes: List[Dict[str, Any]] = []
    for ioc in bundle.get("iocs", []):
        ioc_type = str(ioc.get("type", "")).lower()
        misp_type, category = MISP_TYPE_MAP.get(ioc_type, ("text", "Other"))
        attributes.append(
            {
                "type": misp_type,
                "category": category,
                "value": str(ioc.get("value", "")),
                "to_ids": True,
                "comment": f"Extracted by The Big Brother ({ioc_type}); confidence {float(ioc.get('confidence') or 0):.2f}",
                "Tag": [{"name": "osint"}, {"name": "the-big-brother"}],
            }
        )
    event = {
        "Event": {
            "info": f"{case.get('name', 'Case')} — The Big Brother",
            "date": generated[:10],
            "distribution": "0",
            "threat_level_id": "2",
            "analysis": "2",
            "Attribute": attributes,
            "Tag": [
                {"name": "osint"},
                {"name": "the-big-brother"},
                {"name": f"case:{case.get('id', '')}"},
            ],
            "Orgc": {"name": "The Big Brother"},
            "Galaxy": [],
            "Object": [],
            "ShadowAttribute": [],
        }
    }
    return json.dumps(event, indent=2, ensure_ascii=False)


def render_pdf(bundle: Dict[str, Any]) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "PDF export requires reportlab. Install it with: pip install 'reportlab>=4.0,<4.1'"
        ) from exc

    case = bundle.get("case", {})
    counts = bundle.get("severity_counts", {})
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=15 * mm,
        bottomMargin=16 * mm,
        title=f"{case.get('name', 'Case report')} — The Big Brother",
        author="The Big Brother",
        subject="Tactical OSINT report",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "BBTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    h2 = ParagraphStyle(
        "BBH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body = ParagraphStyle(
        "BBBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    small = ParagraphStyle(
        "BBSmall",
        parent=body,
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#475569"),
    )

    def p(value: Any, style=body) -> Paragraph:
        return Paragraph(xml_escape(str(value if value is not None else "")), style)

    elements: List[Any] = [
        Paragraph(xml_escape(str(case.get("name", "Untitled case"))), title_style),
        p("CONFIDENTIAL // TACTICAL OSINT REPORT", small),
        Spacer(1, 6),
    ]
    meta_rows = [
        ["Case ID", str(case.get("id", ""))],
        ["Target", str(case.get("target", "—"))],
        ["Generated", str(bundle.get("generated_at", ""))],
        ["Evidence seal (SHA-256)", str(bundle.get("seal_sha256", ""))],
        ["Runs / entities / edges", f"{len(bundle.get('runs', []))} / {bundle.get('graph', {}).get('node_count', 0)} / {bundle.get('graph', {}).get('edge_count', 0)}"],
        ["Severity counts", "  ".join(f"{sev.upper()} {counts.get(sev, 0)}" for sev in SEVERITY_ORDER)],
        ["Highest run risk", f"{bundle.get('max_risk_score', 0)}/100"],
    ]
    meta_table = Table([[p(k, small), p(v, small)] for k, v in meta_rows], colWidths=[48 * mm, 130 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
            ]
        )
    )
    elements.append(meta_table)

    elements.append(Paragraph("Findings", h2))
    finding_rows = [[p(h, small) for h in ("Severity", "Title", "Tool", "Recommendation")]]
    for finding in bundle.get("findings", [])[:120]:
        finding_rows.append(
            [
                p(str(finding.get("severity", "")).upper(), small),
                p(finding.get("title", ""), small),
                p(finding.get("tool", ""), small),
                p(finding.get("recommendation", ""), small),
            ]
        )
    if len(finding_rows) == 1:
        finding_rows.append([p("No findings.", small), "", "", ""])
    findings_table = Table(finding_rows, colWidths=[19 * mm, 52 * mm, 27 * mm, 80 * mm], repeatRows=1)
    findings_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    elements.append(findings_table)

    elements.append(Paragraph("Indicators", h2))
    ioc_rows = [[p(h, small) for h in ("Type", "Value", "Confidence")]]
    for ioc in bundle.get("iocs", [])[:250]:
        ioc_rows.append(
            [
                p(ioc.get("type", ""), small),
                p(ioc.get("value", ""), small),
                p(f"{float(ioc.get('confidence') or 0):.2f}", small),
            ]
        )
    if len(ioc_rows) == 1:
        ioc_rows.append([p("No indicators.", small), "", ""])
    ioc_table = Table(ioc_rows, colWidths=[30 * mm, 118 * mm, 30 * mm], repeatRows=1)
    ioc_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    elements.append(ioc_table)

    elements.append(Paragraph("Runs", h2))
    run_rows = [[p(h, small) for h in ("Run", "Tool", "Status", "Risk", "Target")]]
    for run in bundle.get("runs", [])[:120]:
        run_rows.append(
            [
                p(run.get("id", ""), small),
                p(run.get("tool", ""), small),
                p(run.get("status", ""), small),
                p(run.get("risk_score", 0), small),
                p(run.get("target", ""), small),
            ]
        )
    if len(run_rows) == 1:
        run_rows.append([p("No runs.", small), "", "", "", ""])
    run_table = Table(run_rows, colWidths=[38 * mm, 35 * mm, 20 * mm, 14 * mm, 71 * mm], repeatRows=1)
    run_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    elements.append(run_table)

    if bundle.get("notes"):
        elements.append(Paragraph("Analyst notes", h2))
        for note in bundle["notes"][:50]:
            elements.append(p(f"{note.get('created_at', '')} — {note.get('body', '')}", small))
            elements.append(Spacer(1, 2))

    elements.append(Spacer(1, 10))
    elements.append(
        p(
            "Generated by The Big Brother VX.2. Findings are leads, not proof; validate before acting. "
            "Use only on targets you are authorised to assess.",
            small,
        )
    )

    def _footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 9 * mm, "The Big Brother VX.2 — CONFIDENTIAL // TACTICAL OSINT REPORT")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(elements, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def render_case(store: CaseStore, case_id: str, fmt: str = "md") -> Tuple[Any, str, str]:
    bundle = build_bundle(store, case_id)
    fmt = (fmt or "md").lower().lstrip(".")
    safe_name = "".join(
        char if char.isalnum() or char in ("-", "_") else "-"
        for char in str(bundle["case"].get("name", "case")).strip()
    )[:60] or "case"
    if fmt in ("md", "markdown"):
        return render_markdown(bundle), "text/markdown; charset=utf-8", f"{safe_name}.md"
    if fmt in ("html", "htm"):
        return render_html(bundle), "text/html; charset=utf-8", f"{safe_name}.html"
    if fmt == "json":
        return render_json(bundle), "application/json", f"{safe_name}.json"
    if fmt == "csv":
        return render_csv(bundle), "text/csv; charset=utf-8", f"{safe_name}.csv"
    if fmt in ("stix", "stix2", "stix21"):
        return render_stix(bundle), "application/stix+json", f"{safe_name}.stix.json"
    if fmt == "misp":
        return render_misp(bundle), "application/json", f"{safe_name}.misp.json"
    if fmt == "pdf":
        return render_pdf(bundle), "application/pdf", f"{safe_name}.pdf"
    raise ValueError(f"unsupported report format: {fmt}")
