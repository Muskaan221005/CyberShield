
import os
import re
import csv
import sqlite3
import hashlib
import ipaddress
from datetime import datetime
from urllib.parse import urlparse

import requests
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, send_file
)

app = Flask(__name__)
app.secret_key = os.environ.get(
    "SECRET_KEY", "cybershield-development-key"
)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

BASE = os.path.dirname(os.path.abspath(__file__))

# Writable temporary storage on Vercel
DB = "/tmp/cybershield.db"
UPLOAD_FOLDER = "/tmp/uploads"
REPORT_FOLDER = "/tmp/reports"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)


# DATABASE
def connect_db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def initialize_database():
    with connect_db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module TEXT,
                subject TEXT,
                result TEXT,
                severity TEXT,
                created_at TEXT
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                sha256 TEXT,
                size INTEGER,
                created_at TEXT
            )
        """)


def save_scan(module, subject, result, severity="INFO"):
    with connect_db() as con:
        con.execute("""
            INSERT INTO scans
            (module, subject, result, severity, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            module,
            subject,
            result,
            severity,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


# MODULE INFORMATION
MODULES = {
    "phishing": {
        "title": "AI Phishing Detection",
        "icon": "🎣",
        "description": "Analyze URLs for suspicious phishing indicators."
    },
    "malware": {
        "title": "Malware Analysis",
        "icon": "🧪",
        "description": "Analyze uploaded files using SHA-256 hashing."
    },
    "network": {
        "title": "Network Monitoring",
        "icon": "🌐",
        "description": "Review network events and suspicious activity."
    },
    "vulnerability": {
        "title": "Vulnerability Scanner",
        "icon": "🔍",
        "description": "Check basic website security configurations."
    },
    "forensics": {
        "title": "Digital Forensics",
        "icon": "🧾",
        "description": "Preserve and verify digital evidence."
    },
    "intelligence": {
        "title": "Threat Intelligence",
        "icon": "🛰️",
        "description": "Analyze IP addresses and domain indicators."
    }
}


# 1. PHISHING DETECTION
def analyze_phishing(url):
    if not url:
        return {"error": "Please enter a URL."}

    candidate = url if "://" in url else "http://" + url
    parsed = urlparse(candidate)

    if not parsed.hostname:
        return {"error": "Invalid URL."}

    score = 0
    reasons = []

    if parsed.scheme != "https":
        score += 15
        reasons.append("HTTPS is not used.")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parsed.hostname):
        score += 25
        reasons.append("URL uses an IP address.")

    if len(url) > 75:
        score += 15
        reasons.append("Unusually long URL.")

    if "@" in parsed.netloc:
        score += 20
        reasons.append("Contains @ symbol.")

    suspicious_words = [
        "login", "verify", "account",
        "secure", "password", "bank", "free"
    ]

    found = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if found:
        score += min(20, 5 * len(found))
        reasons.append(
            "Suspicious keywords: " + ", ".join(found)
        )

    score = min(score, 100)

    if score >= 50:
        verdict = "HIGH RISK"
        severity = "HIGH"
    elif score >= 25:
        verdict = "SUSPICIOUS"
        severity = "WARNING"
    else:
        verdict = "LOW RISK"
        severity = "INFO"

    save_scan("Phishing", url, verdict, severity)

    return {
        "verdict": verdict,
        "score": score,
        "reasons": reasons or [
            "No basic warning indicators detected."
        ]
    }


# 2. MALWARE ANALYSIS
def analyze_malware(file):
    if not file or not file.filename:
        return {"error": "Please select a file."}

    filename = os.path.basename(file.filename)
    data = file.read()

    if not data:
        return {"error": "The file is empty."}

    sha256 = hashlib.sha256(data).hexdigest()
    size = len(data)

    result = {
        "filename": filename,
        "sha256": sha256,
        "size": size,
        "note": "Static analysis only. File was not executed."
    }

    suspicious_extensions = [
        ".exe", ".dll", ".bat", ".cmd",
        ".ps1", ".vbs", ".scr"
    ]

    if os.path.splitext(filename)[1].lower() in suspicious_extensions:
        result["warning"] = (
            "Executable or script extension detected."
        )

    save_scan("Malware", filename, "File hash calculated")

    return result


# 3. NETWORK MONITORING
def analyze_network(event_type, source, destination, port):
    try:
        port = int(port) if port else 0

        if port < 0 or port > 65535:
            return {"error": "Invalid port number."}

    except ValueError:
        return {"error": "Port must be numeric."}

    suspicious = (
        event_type in ["port_scan", "failed_login"]
        or port in [23, 445, 3389]
    )

    status = "SUSPICIOUS" if suspicious else "NORMAL"
    severity = "WARNING" if suspicious else "INFO"

    result = {
        "event": event_type,
        "source": source,
        "destination": destination,
        "port": port,
        "status": status
    }

    save_scan("Network", source, status, severity)

    return result


# 4. VULNERABILITY SCANNER
def scan_website(url):
    if not url:
        return {"error": "Enter a website URL."}

    candidate = url if "://" in url else "https://" + url
    parsed = urlparse(candidate)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"error": "Invalid website URL."}

    try:
        response = requests.get(
            candidate,
            timeout=7,
            allow_redirects=True,
            headers={
                "User-Agent": "CyberShield-Academic-Scanner"
            }
        )

        headers = response.headers

        checks = {
            "Content-Security-Policy":
                "Content-Security-Policy" in headers,
            "Strict-Transport-Security":
                "Strict-Transport-Security" in headers,
            "X-Content-Type-Options":
                "X-Content-Type-Options" in headers,
            "X-Frame-Options":
                "X-Frame-Options" in headers,
            "Referrer-Policy":
                "Referrer-Policy" in headers
        }

        missing = [
            key for key, value in checks.items()
            if not value
        ]

        result = {
            "url": candidate,
            "status_code": response.status_code,
            "checks": checks,
            "missing": missing
        }

        save_scan(
            "Vulnerability",
            candidate,
            "Header review completed",
            "WARNING" if missing else "INFO"
        )

        return result

    except requests.RequestException as error:
        return {"error": str(error)}


# 5. DIGITAL FORENSICS
def analyze_evidence(file):
    if not file or not file.filename:
        return {"error": "Select an evidence file."}

    filename = os.path.basename(file.filename)
    data = file.read()

    if not data:
        return {"error": "Empty evidence file."}

    digest = hashlib.sha256(data).hexdigest()
    size = len(data)

    with connect_db() as con:
        con.execute("""
            INSERT INTO evidence
            (filename, sha256, size, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            filename,
            digest,
            size,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

    save_scan("Forensics", filename, "Evidence hash recorded")

    return {
        "filename": filename,
        "sha256": digest,
        "size": size,
        "note": "Evidence hash recorded for integrity verification."
    }


# 6. THREAT INTELLIGENCE
def analyze_intelligence(indicator):
    if not indicator:
        return {"error": "Enter an IP or domain."}

    valid = False

    try:
        ipaddress.ip_address(indicator)
        valid = True
    except ValueError:
        valid = bool(re.fullmatch(
            r"(?=.{1,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}",
            indicator
        ))

    if not valid:
        return {"error": "Invalid IP address or domain format."}

    result = {
        "indicator": indicator,
        "status": "Format validated",
        "note": "No live threat reputation lookup was performed."
    }

    save_scan(
        "Threat Intelligence",
        indicator,
        "Indicator validated"
    )

    return result


# DASHBOARD
@app.route("/")
def dashboard():
    with connect_db() as con:
        total = con.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        alerts = con.execute(
            "SELECT COUNT(*) FROM scans "
            "WHERE severity IN ('HIGH','WARNING')"
        ).fetchone()[0]

        files = con.execute(
            "SELECT COUNT(*) FROM evidence"
        ).fetchone()[0]

        network = con.execute(
            "SELECT COUNT(*) FROM scans WHERE module='Network'"
        ).fetchone()[0]

        history_records = con.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 7"
        ).fetchall()

    stats = {
        "total": total,
        "alerts": alerts,
        "files": files,
        "network": network
    }

    return render_template(
        "dashboard.html",
        stats=stats,
        total_scans=total,
        threat_alerts=alerts,
        network_events=network,
        history=history_records,
        modules=MODULES
    )


# MODULE ROUTES
@app.route("/module/<name>", methods=["GET", "POST"])
def module(name):
    if name not in MODULES:
        return "Module not found", 404

    result = None

    if request.method == "POST":

        if name == "phishing":
            result = analyze_phishing(
                request.form.get("url", "")
            )

        elif name == "malware":
            result = analyze_malware(
                request.files.get("file")
            )

        elif name == "network":
            result = analyze_network(
                request.form.get("event_type", ""),
                request.form.get("source", ""),
                request.form.get("destination", ""),
                request.form.get("port", "")
            )

        elif name == "vulnerability":
            result = scan_website(
                request.form.get("url", "")
            )

        elif name == "forensics":
            result = analyze_evidence(
                request.files.get("file")
            )

        elif name == "intelligence":
            result = analyze_intelligence(
                request.form.get("indicator", "")
            )

    with connect_db() as con:
        records = con.execute(
            "SELECT * FROM scans WHERE module=? "
            "ORDER BY id DESC LIMIT 10",
            (
                MODULES[name]["title"]
                .replace("AI ", "")
                .replace(" File Analysis", ""),
            )
        ).fetchall()

    return render_template(
        "module.html",
        name=name,
        module=MODULES[name],
        result=result,
        records=records
    )


# SCAN HISTORY
@app.route("/history")
def history():
    with connect_db() as con:
        records = con.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "history.html",
        records=records,
        modules=MODULES
    )


# CSV REPORT
@app.route("/export")
def export():
    path = os.path.join(
        REPORT_FOLDER, "scan_report.csv"
    )

    with connect_db() as con:
        records = con.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        writer.writerow([
            "ID", "Module", "Subject",
            "Result", "Severity", "Date"
        ])

        for row in records:
            writer.writerow(list(row))

    return send_file(path, as_attachment=True)


@app.errorhandler(413)
def file_too_large(error):
    return "File too large. Maximum size is 10 MB.", 413


initialize_database()


if __name__ == "__main__":
    app.run(debug=True)
