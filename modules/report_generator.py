"""
report_generator.py — Phase 5
================================
Generates PDF and HTML forensic reports from analysis summary data.
"""
import os
import datetime
from typing import Any, Dict


def build_summary(results: Dict[str, Any], args) -> Dict[str, Any]:
    """
    Aggregate all module results into a single summary dict for reporting.
    """
    summary = {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "image_path": args.image,
        "output_dir": args.output,
        "report_format": args.report,
    }

    # Hashes from Phase 2
    if "hashes" in results:
        summary["md5"]    = results["hashes"].get("md5", "N/A")
        summary["sha256"] = results["hashes"].get("sha256", "N/A")
    else:
        summary["md5"]    = "N/A"
        summary["sha256"] = "N/A"

    # Drive info from Phase 2
    if "drive_info" in results:
        summary["drive_size_gb"] = results["drive_info"].get("size_gb", "N/A")
    else:
        summary["drive_size_gb"] = "N/A"

    # Partition parser results from Phase 2.5
    if "partition" in results:
        summary["total_files"]   = len(results["partition"].get("all_files", []))
        summary["normal_files"]  = len(results["partition"].get("normal_files", []))
        summary["deleted_files"] = len(results["partition"].get("deleted_files", []))
        summary["deleted_file_list"] = results["partition"].get("deleted_files", [])
        summary["normal_file_list"]  = results["partition"].get("normal_files", [])
    else:
        summary["total_files"]   = 0
        summary["normal_files"]  = 0
        summary["deleted_files"] = 0
        summary["deleted_file_list"] = []
        summary["normal_file_list"]  = []

    # TRIM results from Phase 3
    if "trim" in results:
        summary["trim_active"]     = results["trim"].get("trim_active", "N/A")
        summary["trim_percentage"] = results["trim"].get("trim_percentage", "N/A")
    else:
        summary["trim_active"]     = "N/A"
        summary["trim_percentage"] = "N/A"

    # Carving results from Phase 3
    if "carved" in results:
        summary["carved_count"] = len(results["carved"])
        summary["carved_files"] = results["carved"]
    else:
        summary["carved_count"] = 0
        summary["carved_files"] = []

    # Wear levelling from Phase 4
    if "blocks" in results:
        summary["blocks_analysed"] = len(results["blocks"])
    else:
        summary["blocks_analysed"] = 0

    if "wipes" in results:
        summary["wipe_regions"] = len(results["wipes"])
    else:
        summary["wipe_regions"] = 0

    return summary


def _generate_html(summary: Dict[str, Any], output_dir: str) -> str:
    """Generate an HTML forensic report."""

    deleted_rows = ""
    for f in summary["deleted_file_list"]:
        deleted_rows += f"""
        <tr>
            <td>{f.get('name', 'N/A')}</td>
            <td>{f.get('path', 'N/A')}</td>
            <td>{f.get('size', 0)} bytes</td>
            <td>{f.get('modified', 'N/A')}</td>
        </tr>"""

    carved_rows = ""
    for f in summary["carved_files"]:
        carved_rows += f"""
        <tr>
            <td>{f.get('filename', 'N/A')}</td>
            <td>{f.get('file_type', 'N/A')}</td>
            <td>{f.get('size', 0)} bytes</td>
            <td>{f.get('confidence', 'N/A')}</td>
            <td>{f.get('offset', 'N/A')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SSD Forensics Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; color: #222; }}
        h1 {{ color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 10px; }}
        h2 {{ color: #34495e; margin-top: 30px; }}
        table {{ border-collapse: collapse; width: 100%; margin-top: 10px; }}
        th {{ background: #2c3e50; color: white; padding: 8px 12px; text-align: left; }}
        td {{ padding: 7px 12px; border-bottom: 1px solid #ddd; }}
        tr:nth-child(even) {{ background: #f5f5f5; }}
        .badge {{ display: inline-block; padding: 3px 10px; border-radius: 4px; font-weight: bold; }}
        .badge-warn {{ background: #f39c12; color: white; }}
        .badge-ok {{ background: #27ae60; color: white; }}
        .meta {{ background: #ecf0f1; padding: 15px; border-radius: 6px; margin-bottom: 20px; }}
        .meta p {{ margin: 5px 0; }}
    </style>
</head>
<body>
    <h1>SSD Forensics &amp; TRIM Recovery Report</h1>
    <div class="meta">
        <p><strong>Generated:</strong> {summary['generated_at']}</p>
        <p><strong>Image:</strong> {summary['image_path']}</p>
        <p><strong>MD5:</strong> {summary['md5']}</p>
        <p><strong>SHA-256:</strong> {summary['sha256']}</p>
        <p><strong>Drive Size:</strong> {summary['drive_size_gb']} GB</p>
    </div>

    <h2>File System Analysis</h2>
    <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>Total Files Found</td><td>{summary['total_files']}</td></tr>
        <tr><td>Normal Files</td><td>{summary['normal_files']}</td></tr>
        <tr><td>Deleted File Records</td><td>{summary['deleted_files']}</td></tr>
    </table>

    <h2>Deleted Files Detected</h2>
    {'<p>No deleted file records found.</p>' if not summary['deleted_file_list'] else f'''
    <table>
        <tr><th>Name</th><th>Path</th><th>Size</th><th>Modified</th></tr>
        {deleted_rows}
    </table>'''}

    <h2>TRIM Analysis</h2>
    <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>TRIM Active</td><td>
            <span class="badge {'badge-warn' if summary['trim_active'] else 'badge-ok'}">
                {'YES' if summary['trim_active'] else 'NO'}
            </span>
        </td></tr>
        <tr><td>Zero-filled Sectors</td><td>{summary['trim_percentage']}%</td></tr>
    </table>

    <h2>File Carving Results</h2>
    {'<p>No files recovered through carving.</p>' if not summary['carved_files'] else f'''
    <table>
        <tr><th>Filename</th><th>Type</th><th>Size</th><th>Confidence</th><th>Offset</th></tr>
        {carved_rows}
    </table>'''}

    <h2>Wear Levelling &amp; Anti-Forensics</h2>
    <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>Blocks Analysed</td><td>{summary['blocks_analysed']}</td></tr>
        <tr><td>Wipe Regions Detected</td><td>{summary['wipe_regions']}</td></tr>
    </table>

    <h2>Forensic Notes</h2>
    <p>
        This report was generated by the SSD Forensics &amp; TRIM Recovery Tool
        (CY-2002/3006 Digital Forensics Project). A TRIM coverage of
        {summary['trim_percentage']}% indicates that the majority of deleted file
        content has been wiped by the SSD firmware. File system metadata (names,
        sizes, timestamps) may still be recoverable even when content is not.
        The SHA-256 hash above serves as the chain-of-custody integrity check
        for the forensic image.
    </p>
</body>
</html>"""

    report_path = os.path.join(output_dir, "forensic_report.html")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(html)
    return report_path


def _generate_pdf(summary: Dict[str, Any], output_dir: str) -> str:
    """Generate a PDF forensic report using reportlab."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        )
    except ImportError:
        print("  [!] reportlab not installed — falling back to HTML report")
        return _generate_html(summary, output_dir)

    report_path = os.path.join(output_dir, "forensic_report.pdf")
    doc = SimpleDocTemplate(report_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", parent=styles["Title"], fontSize=18, spaceAfter=6)
    h2_style    = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, spaceAfter=4)
    normal      = styles["Normal"]

    story = []

    # Title
    story.append(Paragraph("SSD Forensics &amp; TRIM Recovery Report", title_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.darkblue))
    story.append(Spacer(1, 0.3*cm))

    # Metadata
    story.append(Paragraph("Case Metadata", h2_style))
    meta_data = [
        ["Generated",   summary["generated_at"]],
        ["Image",       summary["image_path"]],
        ["MD5",         summary["md5"]],
        ["SHA-256",     summary["sha256"]],
        ["Drive Size",  f"{summary['drive_size_gb']} GB"],
    ]
    meta_table = Table(meta_data, colWidths=[4*cm, 13*cm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR",  (0,0), (0,-1), colors.white),
        ("FONTNAME",   (0,0), (0,-1), "Helvetica-Bold"),
        ("BACKGROUND", (1,0), (1,-1), colors.HexColor("#ecf0f1")),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
        ("FONTSIZE",   (0,0), (-1,-1), 9),
        ("PADDING",    (0,0), (-1,-1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.5*cm))

    # File System Analysis
    story.append(Paragraph("File System Analysis", h2_style))
    fs_data = [
        ["Metric", "Value"],
        ["Total Files Found",      str(summary["total_files"])],
        ["Normal Files",           str(summary["normal_files"])],
        ["Deleted File Records",   str(summary["deleted_files"])],
    ]
    fs_table = Table(fs_data, colWidths=[8*cm, 9*cm])
    fs_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR",  (0,0), (-1,0), colors.white),
        ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f5f5f5")]),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
        ("FONTSIZE",   (0,0), (-1,-1), 9),
        ("PADDING",    (0,0), (-1,-1), 6),
    ]))
    story.append(fs_table)
    story.append(Spacer(1, 0.5*cm))

    # Deleted Files
    story.append(Paragraph("Deleted Files Detected", h2_style))
    if summary["deleted_file_list"]:
        del_data = [["Name", "Path", "Size", "Modified"]]
        for f in summary["deleted_file_list"]:
            del_data.append([
                f.get("name", "N/A"),
                f.get("path", "N/A"),
                f"{f.get('size', 0)} bytes",
                str(f.get("modified", "N/A")),
            ])
        del_table = Table(del_data, colWidths=[4*cm, 6*cm, 3*cm, 4*cm])
        del_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR",  (0,0), (-1,0), colors.white),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("PADDING",    (0,0), (-1,-1), 5),
        ]))
        story.append(del_table)
    else:
        story.append(Paragraph("No deleted file records found.", normal))
    story.append(Spacer(1, 0.5*cm))

    # TRIM Analysis
    story.append(Paragraph("TRIM Analysis", h2_style))
    trim_data = [
        ["Metric", "Value"],
        ["TRIM Active",          "YES" if summary["trim_active"] else "NO"],
        ["Zero-filled Sectors",  f"{summary['trim_percentage']}%"],
    ]
    trim_table = Table(trim_data, colWidths=[8*cm, 9*cm])
    trim_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR",  (0,0), (-1,0), colors.white),
        ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f5f5f5")]),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
        ("FONTSIZE",   (0,0), (-1,-1), 9),
        ("PADDING",    (0,0), (-1,-1), 6),
    ]))
    story.append(trim_table)
    story.append(Spacer(1, 0.5*cm))

    # Carving Results
    story.append(Paragraph("File Carving Results", h2_style))
    if summary["carved_files"]:
        carve_data = [["Filename", "Type", "Size", "Confidence", "Offset"]]
        for f in summary["carved_files"]:
            carve_data.append([
                f.get("filename", "N/A"),
                f.get("file_type", "N/A"),
                f"{f.get('size', 0)} bytes",
                f.get("confidence", "N/A"),
                str(f.get("offset", "N/A")),
            ])
        carve_table = Table(carve_data, colWidths=[4*cm, 2.5*cm, 3*cm, 3*cm, 4.5*cm])
        carve_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR",  (0,0), (-1,0), colors.white),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("PADDING",    (0,0), (-1,-1), 5),
        ]))
        story.append(carve_table)
    else:
        story.append(Paragraph("No files recovered through carving.", normal))
    story.append(Spacer(1, 0.5*cm))

    # Wear Levelling
    story.append(Paragraph("Wear Levelling &amp; Anti-Forensics", h2_style))
    wear_data = [
        ["Metric", "Value"],
        ["Blocks Analysed",      str(summary["blocks_analysed"])],
        ["Wipe Regions Detected", str(summary["wipe_regions"])],
    ]
    wear_table = Table(wear_data, colWidths=[8*cm, 9*cm])
    wear_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR",  (0,0), (-1,0), colors.white),
        ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f5f5f5")]),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
        ("FONTSIZE",   (0,0), (-1,-1), 9),
        ("PADDING",    (0,0), (-1,-1), 6),
    ]))
    story.append(wear_table)
    story.append(Spacer(1, 0.5*cm))

    # Forensic Notes
    story.append(Paragraph("Forensic Notes", h2_style))
    story.append(Paragraph(
        f"This report was generated by the SSD Forensics &amp; TRIM Recovery Tool "
        f"(CY-2002/3006 Digital Forensics Project). A TRIM coverage of "
        f"{summary['trim_percentage']}% indicates that the majority of deleted file "
        f"content has been wiped by the SSD firmware. File system metadata (names, "
        f"sizes, timestamps) may still be recoverable even when content is not. "
        f"The SHA-256 hash above serves as the chain-of-custody integrity check "
        f"for the forensic image.",
        normal
    ))

    doc.build(story)
    return report_path


def generate_report(summary: Dict[str, Any], output_dir: str, fmt: str = "pdf") -> str:
    """
    Generate forensic report in the requested format.
    fmt: 'pdf', 'html', or 'both'
    Returns path to generated report file.
    """
    os.makedirs(output_dir, exist_ok=True)

    if fmt == "html":
        return _generate_html(summary, output_dir)
    elif fmt == "pdf":
        return _generate_pdf(summary, output_dir)
    elif fmt == "both":
        _generate_html(summary, output_dir)
        return _generate_pdf(summary, output_dir)
    else:
        return _generate_pdf(summary, output_dir)