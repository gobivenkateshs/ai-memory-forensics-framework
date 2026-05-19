"""
Module 7: Report Generator
Generates comprehensive forensic investigation PDF reports.
"""
import os
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

try:
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, PageBreak, KeepTogether
    )
    from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
    REPORTLAB = True
except ImportError:
    REPORTLAB = False
    logger.warning("reportlab not installed — generating text report instead.")


DARK = colors.HexColor("#0a0d12")
ACCENT = colors.HexColor("#00c97a")
ACCENT2 = colors.HexColor("#7c3aed")
DANGER = colors.HexColor("#ef4444")
WARN = colors.HexColor("#f59e0b")
SAFE = colors.HexColor("#10b981")
SURFACE = colors.HexColor("#161c2b")
MUTED = colors.HexColor("#64748b")
WHITE = colors.white
LIGHT_GRAY = colors.HexColor("#f1f5f9")
BORDER = colors.HexColor("#1e2840")

SEV_COLORS = {
    "critical": DANGER,
    "high": WARN,
    "medium": colors.HexColor("#3b82f6"),
    "low": SAFE,
}


class ReportGenerator:
    def __init__(self, job_id, dump_path, mem_artifacts, proc_results,
                 ai_results, scan_results, ioc_results, timeline, output_dir):
        self.job_id = job_id
        self.dump_path = dump_path
        self.mem = mem_artifacts
        self.procs = proc_results
        self.ai = ai_results
        self.scan = scan_results
        self.iocs = ioc_results
        self.timeline = timeline
        self.output_dir = output_dir
        self.report_time = datetime.utcnow()

    def generate(self) -> str:
        out_path = str(Path(self.output_dir) / f"{self.job_id}.pdf")
        if REPORTLAB:
            self._generate_pdf(out_path)
        else:
            self._generate_text(out_path.replace(".pdf", ".txt"))
            out_path = out_path.replace(".pdf", ".txt")
        logger.info(f"Report saved: {out_path}")
        return out_path

    def _generate_pdf(self, path: str):
        doc = SimpleDocTemplate(
            path, pagesize=A4,
            leftMargin=1.8*cm, rightMargin=1.8*cm,
            topMargin=2*cm, bottomMargin=2*cm,
        )
        styles = getSampleStyleSheet()
        story = []

        # ── Custom styles ──
        h1 = ParagraphStyle("H1", fontSize=22, fontName="Helvetica-Bold",
                            textColor=DARK, spaceAfter=6)
        h2 = ParagraphStyle("H2", fontSize=14, fontName="Helvetica-Bold",
                            textColor=DARK, spaceBefore=16, spaceAfter=6,
                            borderPad=4, leftIndent=0)
        h3 = ParagraphStyle("H3", fontSize=11, fontName="Helvetica-Bold",
                            textColor=SURFACE, spaceBefore=10, spaceAfter=4)
        body = ParagraphStyle("Body", fontSize=9, fontName="Helvetica",
                              textColor=colors.HexColor("#374151"), spaceAfter=4, leading=14)
        mono = ParagraphStyle("Mono", fontSize=8, fontName="Courier",
                              textColor=colors.HexColor("#1e293b"),
                              backColor=LIGHT_GRAY, spaceAfter=4, leading=12,
                              leftIndent=8, rightIndent=8, borderPad=4)
        caption = ParagraphStyle("Caption", fontSize=8, fontName="Helvetica",
                                 textColor=MUTED, spaceAfter=2)

        severity = self.ai.get("severity_score", 0)
        sev_color = DANGER if severity >= 7 else WARN if severity >= 4 else SAFE
        sev_label = "CRITICAL" if severity >= 7 else "HIGH" if severity >= 4 else "MEDIUM"

        # ── Cover block ──
        cover_data = [[
            Paragraph(f"<font color='#{DARK.hexval()[2:]}' size='24'><b>AI Memory Forensics</b></font><br/>"
                      f"<font color='#{ACCENT2.hexval()[2:]}' size='14'>Malware Investigation Report</font>", styles["Normal"]),
            Paragraph(f"<font color='#{sev_color.hexval()[2:]}' size='28'><b>{severity}/10</b></font><br/>"
                      f"<font color='#{MUTED.hexval()[2:]}' size='10'>{sev_label} RISK</font>", styles["Normal"]),
        ]]
        cover_tbl = Table(cover_data, colWidths=["65%", "35%"])
        cover_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#e2e8f0")),
            ("LINEAFTER", (0, 0), (0, 0), 0.5, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 16),
            ("RIGHTPADDING", (0, 0), (-1, -1), 16),
            ("TOPPADDING", (0, 0), (-1, -1), 14),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ]))
        story.append(cover_tbl)
        story.append(Spacer(1, 0.3*cm))

        # Meta table
        dump_info = self.mem.get("dump_info", {})
        meta = [
            ["Job ID", self.job_id[:16] + "..."],
            ["Analysis Date", self.report_time.strftime("%Y-%m-%d %H:%M UTC")],
            ["Memory Dump", Path(self.dump_path).name],
            ["Dump Size", f"{dump_info.get('size_mb', 0):.1f} MB"],
            ["MD5", dump_info.get("md5", "N/A")[:32]],
            ["SHA-256", (dump_info.get("sha256", "N/A") or "")[:40] + "..."],
            ["Volatility Mode", "Live" if dump_info.get("volatility_mode") else "Simulation"],
        ]
        meta_tbl = Table([[Paragraph(k, caption), Paragraph(v, mono)] for k, v in meta],
                         colWidths=["30%", "70%"])
        meta_tbl.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_GRAY),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(meta_tbl)
        story.append(Spacer(1, 0.4*cm))

        # ── Executive Summary ──
        story.append(Paragraph("Executive Summary", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        threats = self.ai.get("threats", [])
        story.append(Paragraph(
            f"This forensic analysis of <b>{Path(self.dump_path).name}</b> identified "
            f"<b>{len(threats)} threat(s)</b> with a combined severity score of "
            f"<b>{severity}/10</b> ({sev_label}). "
            f"The investigation detected {self.ai.get('detection_stats',{}).get('critical',0)} critical, "
            f"{self.ai.get('detection_stats',{}).get('high',0)} high, and "
            f"{self.ai.get('detection_stats',{}).get('medium',0)} medium severity anomalies. "
            f"A total of {self.iocs.get('total',0)} indicators of compromise (IOCs) were extracted, "
            f"including malicious IP addresses, suspicious domains, registry persistence keys, and "
            f"obfuscated command executions. "
            f"YARA scanning matched {self.scan.get('total_matches',0)} rule(s). "
            f"The attack timeline spans approximately {self.timeline.get('attack_duration_estimate','unknown')}.",
            body
        ))
        story.append(Spacer(1, 0.2*cm))

        # Behavior flags
        beh = self.ai.get("behavior_summary", {})
        flags = [(k.replace("_", " ").title(), v) for k, v in beh.items()]
        flag_data = [[
            Paragraph(name, caption),
            Paragraph("✓ DETECTED" if val else "✗ Not found",
                      ParagraphStyle("Flag", fontSize=8, fontName="Helvetica-Bold",
                                     textColor=DANGER if val else SAFE)),
        ] for name, val in flags]
        if flag_data:
            flag_tbl = Table(flag_data, colWidths=["60%", "40%"])
            flag_tbl.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [WHITE, LIGHT_GRAY]),
            ]))
            story.append(flag_tbl)
        story.append(PageBreak())

        # ── Threats ──
        story.append(Paragraph("Detected Threats", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        for i, threat in enumerate(threats[:20], 1):
            sc = SEV_COLORS.get(threat.get("severity","low"), SAFE)
            tbl_data = [
                [Paragraph(f"#{i} — {threat.get('process','?')} (PID {threat.get('pid','')})", h3),
                 Paragraph(f"<b>{threat.get('severity','').upper()}</b>  Score: {threat.get('combined_score',0):.0f}/100",
                           ParagraphStyle("Sev", fontSize=9, fontName="Helvetica-Bold",
                                         textColor=sc, alignment=TA_RIGHT))],
            ]
            hdr_tbl = Table(tbl_data, colWidths=["70%", "30%"])
            hdr_tbl.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "BOTTOM")]))
            story.append(hdr_tbl)
            story.append(Paragraph(threat.get("description", ""), body))
            if threat.get("risk_flags"):
                for flag in threat["risk_flags"]:
                    story.append(Paragraph(f"• {flag}", body))
            if threat.get("cmdline"):
                story.append(Paragraph(f"<b>Command:</b> {threat['cmdline'][:120]}...", mono))
            story.append(Spacer(1, 0.2*cm))

        story.append(PageBreak())

        # ── IOCs ──
        story.append(Paragraph("Indicators of Compromise (IOCs)", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        ioc_list = self.iocs.get("iocs", [])
        if ioc_list:
            ioc_rows = [["Type", "Value", "Severity"]]
            for ioc in ioc_list[:40]:
                ioc_rows.append([
                    Paragraph(ioc.get("type","").replace("_"," ").upper(), caption),
                    Paragraph(ioc.get("value","")[:60], mono),
                    Paragraph(ioc.get("severity","").upper(),
                              ParagraphStyle("IS", fontSize=8, fontName="Helvetica-Bold",
                                            textColor=SEV_COLORS.get(ioc.get("severity","low"), SAFE))),
                ])
            ioc_tbl = Table(ioc_rows, colWidths=["20%", "60%", "20%"])
            ioc_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), SURFACE),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(ioc_tbl)

        story.append(PageBreak())

        # ── MITRE ATT&CK ──
        story.append(Paragraph("MITRE ATT&CK Techniques", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        techniques = self.ai.get("mitre_techniques", [])
        if techniques:
            t_rows = [["Technique ID", "Name", "Tactic"]]
            for t in techniques:
                t_rows.append([t.get("id",""), t.get("name",""), t.get("tactic","")])
            t_tbl = Table(t_rows, colWidths=["15%", "35%", "50%"])
            t_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), SURFACE),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(t_tbl)

        story.append(PageBreak())

        # ── Attack Timeline ──
        story.append(Paragraph("Attack Timeline", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        for ev in self.timeline.get("events", [])[:25]:
            sc = SEV_COLORS.get(ev.get("severity","low"), SAFE)
            story.append(Paragraph(
                f"[{ev.get('relative_label','T+??')}] <b>{ev.get('title','')}</b>",
                ParagraphStyle("TL", fontSize=9, fontName="Helvetica-Bold", textColor=sc, spaceAfter=2)
            ))
            story.append(Paragraph(ev.get("detail",""), body))
            story.append(Spacer(1, 0.1*cm))

        story.append(PageBreak())

        # ── YARA Results ──
        story.append(Paragraph("YARA Malware Scan Results", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        for match in self.scan.get("yara_matches", []):
            sc = SEV_COLORS.get(match.get("severity","medium"), WARN)
            story.append(Paragraph(
                f"Rule: <b>{match.get('rule','')}</b>  [{match.get('severity','').upper()}]",
                ParagraphStyle("YR", fontSize=9, fontName="Helvetica-Bold", textColor=sc, spaceAfter=2)
            ))
            story.append(Paragraph(match.get("description",""), body))
            story.append(Paragraph(f"Offset: {match.get('offset','')}  |  Strings: {', '.join(match.get('matched_strings',[])[:3])}", mono))
            story.append(Spacer(1, 0.15*cm))

        story.append(PageBreak())

        # ── Remediation ──
        story.append(Paragraph("Recommended Remediation Actions", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.2*cm))
        remediation = self._build_remediation()
        for i, action in enumerate(remediation, 1):
            story.append(Paragraph(f"{i}. {action}", body))

        # Footer
        story.append(Spacer(1, 0.5*cm))
        story.append(HRFlowable(width="100%", thickness=0.5, color=MUTED))
        story.append(Paragraph(
            f"Generated by AI Memory Forensics Framework v2.1 · {self.report_time.strftime('%Y-%m-%d %H:%M UTC')} · Job {self.job_id[:8]}",
            ParagraphStyle("Footer", fontSize=7, textColor=MUTED, alignment=TA_CENTER)
        ))

        doc.build(story)

    def _build_remediation(self) -> list:
        actions = [
            "Immediately isolate the affected system from the network to prevent further C2 communication.",
            "Terminate and quarantine all identified malicious processes: " +
            ", ".join(t.get("process","") for t in self.ai.get("threats",[])[:5]),
            "Remove persistence mechanisms: delete identified registry Run keys and scheduled tasks.",
            "Block identified malicious IP addresses and domains at the perimeter firewall.",
            "Search for and remove all files identified in suspicious paths (C:\\Windows\\Temp\\, etc.).",
            "Reset credentials for all accounts that were active on the compromised system.",
            "Perform a full AV/EDR scan on the affected system and all systems it communicated with.",
            "Review and harden PowerShell execution policy across the environment.",
            "Enable Windows Defender Credential Guard to prevent future credential theft.",
            "Collect and preserve all forensic artifacts before reimaging the system.",
            "Conduct threat hunt across the environment for the identified IOCs.",
            "Review and update SIEM detection rules based on identified TTPs.",
            "Submit identified file hashes to threat intelligence platforms for broader context.",
            "File an incident report and notify relevant stakeholders per your IR plan.",
        ]
        return actions

    def _generate_text(self, path: str):
        lines = [
            "=" * 70,
            "AI MEMORY FORENSICS — INVESTIGATION REPORT",
            f"Job: {self.job_id}",
            f"Date: {self.report_time.isoformat()}",
            f"Dump: {self.dump_path}",
            f"Severity: {self.ai.get('severity_score', 0)}/10",
            "=" * 70,
            "",
            "THREATS DETECTED:",
        ]
        for t in self.ai.get("threats", []):
            lines.append(f"  [{t['severity'].upper()}] {t['process']} (PID {t['pid']}) — Score {t['combined_score']:.0f}/100")
            for flag in t.get("risk_flags", []):
                lines.append(f"    • {flag}")
        lines += ["", "IOCS:"]
        for ioc in self.iocs.get("iocs", []):
            lines.append(f"  [{ioc['type']}] {ioc['value']}  ({ioc['severity']})")
        lines += ["", "REMEDIATION:"]
        for i, a in enumerate(self._build_remediation(), 1):
            lines.append(f"  {i}. {a}")
        with open(path, "w") as f:
            f.write("\n".join(lines))
