
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import shutil
import subprocess

from fastapi import FastAPI, File, HTTPException, UploadFile, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from database import get_db
from models import Scan, Finding
from fastapi.responses import StreamingResponse
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from io import BytesIO
from xml.sax.saxutils import escape


# =========================
# Application Configuration
# =========================

app = FastAPI(
    title="Secure Coding Assistant API",
    description="API for detecting security vulnerabilities in Python and JavaScript code.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =========================
# Project Paths & Settings
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
RULES_PATH = BASE_DIR / "security-rules" / "custom.yml"

ALLOWED_EXTENSIONS = {".py", ".js", ".jsx"}
MAX_FILE_SIZE = 1 * 1024 * 1024
SCAN_TIMEOUT = 60


# =========================
# Severity Mapping
# =========================

SEVERITY_MAP = {
    "ERROR": "High",
    "WARNING": "Medium",
    "INFO": "Low",
}


# =========================
# Home Endpoint
# =========================

@app.get("/")
def home():
    return {
        "message": "Secure Coding Assistant API is running",
        "docs": "/docs",
        "version": "1.0.0",
    }


# =========================
# Health Check
# =========================

@app.get("/api/health")
def health():
    semgrep_path = shutil.which("semgrep")

    return {
        "status": "healthy",
        "scanner_installed": semgrep_path is not None,
        "rules_file_exists": RULES_PATH.exists(),
        "scanner": "Semgrep",
    }


# =========================
# Security Scan Endpoint
# =========================

@app.post("/api/scans")
async def scan_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):

    filename = Path(file.filename or "").name

    if not filename:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename.",
        )

    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Only Python (.py) and JavaScript (.js, .jsx) files are supported.",
        )

    if not RULES_PATH.is_file():
        raise HTTPException(
            status_code=500,
            detail="Security rules file not found.",
        )

    semgrep_path = shutil.which("semgrep")

    if semgrep_path is None:
        raise HTTPException(
            status_code=503,
            detail="Semgrep is not installed or is not available in PATH.",
        )

    content = await file.read(MAX_FILE_SIZE + 1)

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty.",
        )

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File is too large. Maximum size is 1 MB.",
        )

    try:
        source_code = content.decode("utf-8")

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file must use UTF-8 text encoding.",
        )

    # Keep the original source lines for accurate code snippets
    source_lines = source_code.splitlines()

    with TemporaryDirectory(prefix="secure_scan_") as temp_dir:

        source_path = Path(temp_dir) / filename

        source_path.write_text(
            source_code,
            encoding="utf-8",
        )

        command = [
            semgrep_path,
            "scan",
            "--config",
            str(RULES_PATH),
            "--json",
            "--quiet",
            str(source_path),
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT,
                check=False,
                stdin=subprocess.DEVNULL,
            )

        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=504,
                detail="The security scan timed out.",
            )

        except OSError:
            raise HTTPException(
                status_code=500,
                detail="Could not start the Semgrep scanner.",
            )

        try:
            scan_data = json.loads(result.stdout or "{}")

        except json.JSONDecodeError:
            raise HTTPException(
                status_code=500,
                detail="Could not read the scanner output.",
            )

        scanner_errors = scan_data.get("errors", [])

        if result.returncode not in (0, 1) and not scanner_errors:
            raise HTTPException(
                status_code=500,
                detail="Semgrep failed to complete the scan.",
            )

    # =========================
    # Process Findings
    # =========================

    findings = []

    for item in scan_data.get("results", []):

        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})

        raw_severity = str(
            extra.get("severity", "INFO")
        ).upper()

        severity = SEVERITY_MAP.get(
            raw_severity,
            "Medium",
        )

        start_line = item.get(
            "start", {}
        ).get("line", 1)

        # Get the actual source code line using Semgrep line number
        code_snippet = (
            source_lines[start_line - 1]
            if isinstance(start_line, int)
            and 1 <= start_line <= len(source_lines)
            else ""
        )

        finding = {
            "rule_id": item.get(
                "check_id",
                "unknown",
            ),

            "name": metadata.get("name") or item.get(
                "check_id",
                "Security Vulnerability",
            ),

            "severity": severity,

            "file": filename,

            "line": start_line,

            "description": extra.get(
                "message",
                "Potential security vulnerability detected.",
            ),

            "recommendation": metadata.get(
                "fix",
                "Review the vulnerable code and apply secure coding practices.",
            ),

            "cwe": metadata.get(
                "cwe",
                [],
            ),

            "code_snippet": code_snippet,
        }

        findings.append(finding)

    # =========================
    # Save Scan and Findings
    # =========================

    try:

        new_scan = Scan(
            filename=filename,
            language=(
                "Python"
                if extension == ".py"
                else "JavaScript"
            ),
            total_findings=len(findings),
            scanner="Semgrep",
        )

        db.add(new_scan)
        db.flush()

        for item in findings:

            new_finding = Finding(
                scan_id=new_scan.id,
                rule_id=item["rule_id"],
                name=item["name"],
                severity=item["severity"],
                file=item["file"],
                line=item["line"],
                description=item["description"],
                recommendation=item["recommendation"],
                cwe=item["cwe"],
                code_snippet=item["code_snippet"],
            )

            db.add(new_finding)

        db.commit()
        db.refresh(new_scan)

        scan_id = new_scan.id

    except Exception as error:

        db.rollback()

        print("Database save error:", str(error))

        raise HTTPException(
            status_code=500,
            detail="Scan completed, but saving results to the database failed.",
        )

    # =========================
    # API Response
    # =========================

    return {
        "success": True,
        "scan_id": scan_id,
        "filename": filename,
        "language": (
            "Python"
            if extension == ".py"
            else "JavaScript"
        ),
        "total_findings": len(findings),
        "findings": findings,
        "scanner_errors": scanner_errors,
        "scanner": "Semgrep",
        "message": (
            "Security scan completed and saved successfully."
            if not scanner_errors
            else "Scan completed with scanner warnings or errors. Review scanner_errors."
        ),
    }


# =========================
# Get All Scans
# =========================

# =========================
# Real-Time Code Scan
# =========================

@app.post("/api/live-scan")
async def live_code_scan(
    payload: dict,
):
    language = payload.get("language")
    source_code = payload.get("code")

    if language not in ("python", "javascript"):
        raise HTTPException(
            status_code=400,
            detail="Only Python and JavaScript are supported.",
        )

    if not isinstance(source_code, str) or not source_code.strip():
        raise HTTPException(
            status_code=400,
            detail="Code cannot be empty.",
        )

    if len(source_code.encode("utf-8")) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Code is too large. Maximum size is 1 MB.",
        )

    if not RULES_PATH.is_file():
        raise HTTPException(
            status_code=500,
            detail="Security rules file not found.",
        )

    semgrep_path = shutil.which("semgrep")

    if semgrep_path is None:
        raise HTTPException(
            status_code=503,
            detail="Semgrep is not installed.",
        )

    extension = ".py" if language == "python" else ".js"
    source_lines = source_code.splitlines()

    with TemporaryDirectory(prefix="live_scan_") as temp_dir:
        source_path = Path(temp_dir) / f"live_code{extension}"

        source_path.write_text(
            source_code,
            encoding="utf-8",
        )

        command = [
       semgrep_path,
        "scan",
        "--config",
        str(RULES_PATH),
        "--json",
        "--quiet",
        "--no-git-ignore",
        str(source_path),
]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT,
                check=False,
                stdin=subprocess.DEVNULL,
            )

        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=504,
                detail="Live scan timed out.",
            )

        except OSError:
            raise HTTPException(
                status_code=500,
                detail="Could not start Semgrep.",
            )

        try:
            scan_data = json.loads(result.stdout or "{}")

        except json.JSONDecodeError:
            raise HTTPException(
                status_code=500,
                detail="Could not read Semgrep output.",
            )

        scanner_errors = scan_data.get("errors", [])

        if result.returncode not in (0, 1) and not scanner_errors:
            raise HTTPException(
                status_code=500,
                detail="Semgrep failed to complete the scan.",
            )

    findings = []

    for item in scan_data.get("results", []):
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})

        raw_severity = str(
            extra.get("severity", "INFO")
        ).upper()

        severity = SEVERITY_MAP.get(
            raw_severity,
            "Medium",
        )

        line = item.get("start", {}).get("line", 1)

        code_snippet = (
            source_lines[line - 1]
            if isinstance(line, int)
            and 1 <= line <= len(source_lines)
            else ""
        )

        findings.append({
            "rule_id": item.get("check_id", "unknown"),
            "name": metadata.get("name") or item.get(
                "check_id",
                "Security Vulnerability",
            ),
            "severity": severity,
            "line": line,
            "description": extra.get(
                "message",
                "Potential security vulnerability detected.",
            ),
            "recommendation": metadata.get(
                "fix",
                "Review the code and apply secure coding practices.",
            ),
            "cwe": metadata.get("cwe", []),
            "code_snippet": code_snippet,
        })

    return {
        "success": True,
        "language": language,
        "total_findings": len(findings),
        "findings": findings,
        "scanner_errors": scanner_errors,
        "message": "Live scan completed.",
    }

@app.get("/api/scans")
def get_all_scans(db: Session = Depends(get_db)):

    scans = (
        db.query(Scan)
        .order_by(Scan.created_at.desc())
        .all()
    )

    return {
        "success": True,
        "total_scans": len(scans),
        "scans": [
            {
                "id": scan.id,
                "filename": scan.filename,
                "language": scan.language,
                "total_findings": scan.total_findings,
                "scanner": scan.scanner,
                "created_at": scan.created_at,
            }
            for scan in scans
        ],
    }


# =========================
# Get Scan Details
# =========================

@app.get("/api/scans/{scan_id}")
def get_scan_details(
    scan_id: int,
    db: Session = Depends(get_db)
):

    scan = db.query(Scan).filter(
        Scan.id == scan_id
    ).first()

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found.",
        )

    return {
        "success": True,
        "scan": {
            "id": scan.id,
            "filename": scan.filename,
            "language": scan.language,
            "total_findings": scan.total_findings,
            "scanner": scan.scanner,
            "created_at": scan.created_at,
        },
    }


# =========================
# Get Findings for a Scan
# =========================

@app.get("/api/scans/{scan_id}/findings")
def get_scan_findings(
    scan_id: int,
    db: Session = Depends(get_db)
):

    scan = db.query(Scan).filter(
        Scan.id == scan_id
    ).first()

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found.",
        )

    findings = db.query(Finding).filter(
        Finding.scan_id == scan_id
    ).all()

    return {
        "success": True,
        "scan_id": scan_id,
        "total_findings": len(findings),
        "findings": [
            {
                "id": finding.id,
                "rule_id": finding.rule_id,
                "name": finding.name,
                "severity": finding.severity,
                "file": finding.file,
                "line": finding.line,
                "description": finding.description,
                "recommendation": finding.recommendation,
                "cwe": finding.cwe,
                "code_snippet": finding.code_snippet,
            }
            for finding in findings
        ],
    }


# =========================
# Get Single Finding Details
# =========================

@app.get("/api/findings/{finding_id}")
def get_finding_details(
    finding_id: int,
    db: Session = Depends(get_db)
):

    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="Finding not found.",
        )

    return {
        "success": True,
        "finding": {
            "id": finding.id,
            "scan_id": finding.scan_id,
            "rule_id": finding.rule_id,
            "name": finding.name,
            "severity": finding.severity,
            "file": finding.file,
            "line": finding.line,
            "description": finding.description,
            "recommendation": finding.recommendation,
            "cwe": finding.cwe,
            "code_snippet": finding.code_snippet,
        },
    }


# =========================
# Generate PDF Security Report
# =========================

@app.get("/api/scans/{scan_id}/report")
def generate_scan_report(
    scan_id: int,
    db: Session = Depends(get_db)
):
    scan = db.query(Scan).filter(
        Scan.id == scan_id
    ).first()

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found."
        )

    findings = db.query(Finding).filter(
        Finding.scan_id == scan_id
    ).all()

    pdf_buffer = BytesIO()

    document = SimpleDocTemplate(
        pdf_buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        textColor=colors.HexColor("#12304A"),
        alignment=TA_CENTER,
        spaceAfter=20,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#087E8B"),
        spaceBefore=14,
        spaceAfter=8,
    )

    normal_style = styles["BodyText"]

    story = []

    # Report Title
    story.append(
        Paragraph(
            "Secure Coding Assistant",
            title_style
        )
    )

    story.append(
        Paragraph(
            "Security Scan Report",
            heading_style
        )
    )

    # Scan Information
    story.append(
        Paragraph(
            f"<b>Scan ID:</b> {scan.id}",
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"<b>File:</b> {escape(scan.filename)}",
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Language:</b> {escape(scan.language)}",
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Scanner:</b> {escape(scan.scanner)}",
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Total Vulnerabilities:</b> {len(findings)}",
            normal_style
        )
    )

    story.append(Spacer(1, 15))

    # Vulnerability Summary
    story.append(
        Paragraph(
            "Vulnerability Summary",
            heading_style
        )
    )

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for finding in findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1

    summary_data = [
        ["Severity", "Count"],
        ["Critical", str(severity_counts["Critical"])],
        ["High", str(severity_counts["High"])],
        ["Medium", str(severity_counts["Medium"])],
        ["Low", str(severity_counts["Low"])],
    ]

    summary_table = Table(
        summary_data,
        colWidths=[250, 200],
    )

    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12304A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 8),
        ])
    )

    story.append(summary_table)
    story.append(Spacer(1, 15))

    # Detailed Findings
    story.append(
        Paragraph(
            "Detailed Vulnerability Findings",
            heading_style
        )
    )

    if not findings:
        story.append(
            Paragraph(
                "No vulnerabilities were detected in this scan.",
                normal_style
            )
        )

    for index, finding in enumerate(findings, start=1):

        story.append(
            Paragraph(
                f"{index}. {escape(finding.name)}",
                heading_style
            )
        )

        story.append(
            Paragraph(
                f"<b>Severity:</b> {escape(finding.severity)}",
                normal_style
            )
        )

        story.append(
            Paragraph(
                f"<b>File:</b> {escape(finding.file)}",
                normal_style
            )
        )

        story.append(
            Paragraph(
                f"<b>Line:</b> {finding.line}",
                normal_style
            )
        )

        story.append(
            Paragraph(
                f"<b>Description:</b> {escape(finding.description or 'No description available.')}",
                normal_style
            )
        )

        story.append(
            Paragraph(
                f"<b>Recommendation:</b> {escape(finding.recommendation or 'No recommendation available.')}",
                normal_style
            )
        )

        cwe_text = finding.cwe

        if isinstance(cwe_text, list):
            cwe_text = ", ".join(str(item) for item in cwe_text)

        story.append(
            Paragraph(
                f"<b>CWE:</b> {escape(str(cwe_text or 'Not specified'))}",
                normal_style
            )
        )

        story.append(
            Paragraph(
                f"<b>Code Snippet:</b> {escape(finding.code_snippet or 'Not available')}",
                normal_style
            )
        )

        story.append(Spacer(1, 10))

    # Build PDF
    document.build(story)

    pdf_buffer.seek(0)

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="security_report_{scan_id}.pdf"'
            )
        },
    )
