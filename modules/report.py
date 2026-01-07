"""
Report Engine
-------------
Collects findings and exports them as JSON and HTML.

این ماژول نتایج تمام اسکنرها را جمع‌آوری می‌کند
و آن‌ها را به صورت JSON و HTML حرفه‌ای خروجی می‌دهد.
"""

import json
from datetime import datetime

VULN_KB = {
    "SQL Injection": {
        "severity": "Critical",
        "exploitability": "High – attacker can bypass authentication or dump database",
        "remediation": "Use parameterized queries (prepared statements) and input validation."
    },
    "Reflected XSS": {
        "severity": "High",
        "exploitability": "Medium – attacker can execute JavaScript in victim browser",
        "remediation": "Escape user input and apply Content-Security-Policy."
    },
    "IDOR": {
        "severity": "Critical",
        "exploitability": "High – attacker can access other users’ data",
        "remediation": "Apply object-level authorization checks on every request."
    },
    "CSRF": {
        "severity": "High",
        "exploitability": "Medium – attacker can force authenticated users to perform actions",
        "remediation": "Use unpredictable CSRF tokens and SameSite cookies."
    },
    "LFI": {
        "severity": "Critical",
        "exploitability": "High – attacker can read server files",
        "remediation": "Never include files based on user input."
    },
    "RFI": {
        "severity": "Critical",
        "exploitability": "Very High – attacker can execute remote code",
        "remediation": "Disable remote file inclusion and validate file paths."
    },
    "Open Redirect": {
        "severity": "Medium",
        "exploitability": "Medium – can be used in phishing attacks",
        "remediation": "Validate and whitelist redirect destinations."
    },
    "Missing Security Header": {
        "severity": "Low",
        "exploitability": "Low – increases attack surface",
        "remediation": "Configure proper security headers on web server."
    },
    "Sensitive File Exposed": {
        "severity": "High",
        "exploitability": "High – attacker can download internal configuration",
        "remediation": "Remove sensitive files from public directories."
    }
}


class ReportEngine:
    def __init__(self, target):
        self.target = target
        self.start_time = datetime.now()

        # All findings grouped by module
        self.data = {
            "target": target,
            "start_time": str(self.start_time),
            "sqli": [],
            "idor": [],
            "xss": [],
            "headers": [],
            "open_redirect": [],
            "csrf": [],
            "lfi_rfi": [],
            "sensitive_files": []
        }

    # ---------- Add Results ----------

    def add_sqli(self, results):
        self.data["sqli"] = results

    def add_idor(self, results):
        self.data["idor"] = results

    def add_xss(self, results):
        self.data["xss"] = results

    def add_headers(self, results):
        self.data["headers"] = results

    def add_open_redirect(self, results):
        self.data["open_redirect"] = results

    def add_csrf(self, results):
        self.data["csrf"] = results

    def add_lfi_rfi(self, results):
        self.data["lfi_rfi"] = results

    def add_sensitive_files(self, results):
        self.data["sensitive_files"] = results

    # ---------- Statistics ----------

    def total_findings(self):
        """
        Returns total number of vulnerabilities
        """
        return sum(len(v) for v in self.data.values() if isinstance(v, list))

    def severity_stats(self):
        """
        Counts High / Medium / Low findings
        """
        stats = {"High": 0, "Medium": 0, "Low": 0}

        for key in self.data:
            if isinstance(self.data[key], list):
                for item in self.data[key]:
                    sev = item.get("severity", "Low")
                    stats[sev] = stats.get(sev, 0) + 1

        return stats

    # ---------- Save JSON ----------

    def save_json(self, filename="scan_report.json"):
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=4)

    # ---------- Save HTML ----------

    def save_html(self, filename="scan_report.html"):
        total = self.total_findings()
        severity = self.severity_stats()

        html = f"""
        <html>
        <head>
            <title>WAVScanner</title>
            <style>
                body {{ font-family: Arial; background:#f4f4f4; padding:20px; }}
                h1 {{ color:#333; }}
                .box {{ background:white; padding:15px; margin-bottom:20px; border-radius:6px; }}
                .high {{ color:red; font-weight:bold; }}
                .medium {{ color:orange; font-weight:bold; }}
                .low {{ color:green; }}
                table {{ width:100%; border-collapse: collapse; }}
                th, td {{ border:1px solid #ddd; padding:8px; font-size:13px; }}
                th {{ background:#333; color:white; }}
            </style>
        </head>
        <body>
            <h1>WAVScanner Report</h1>

            <div class="box">
                <b>Target:</b> {self.target}<br>
                <b>Scan Time:</b> {self.start_time}<br>
                <b>Total Findings:</b> {total}<br>
                <b>High:</b> {severity["High"]} |
                <b>Medium:</b> {severity["Medium"]} |
                <b>Low:</b> {severity["Low"]}
            </div>

            <div class="box"><h2>SQL Injection</h2>{self._render_table(self.data["sqli"])}</div>
            <div class="box"><h2>IDOR</h2>{self._render_table(self.data["idor"])}</div>
            <div class="box"><h2>XSS</h2>{self._render_table(self.data["xss"])}</div>
            <div class="box"><h2>Security Headers</h2>{self._render_table(self.data["headers"])}</div>
            <div class="box"><h2>CSRF</h2>{self._render_table(self.data["csrf"])}</div>
            <div class="box"><h2>Open Redirect</h2>{self._render_table(self.data["open_redirect"])}</div>
            <div class="box"><h2>LFI & RFI</h2>{self._render_table(self.data["lfi_rfi"])}</div>
            <div class="box"><h2>Sensitive Files</h2>{self._render_table(self.data["sensitive_files"])}</div>

        </body>
        </html>
        """

        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)

    # ---------- Helpers ----------

    def _render_table(self, items):
        if not items:
            return "<p class='ok'>No issues found.</p>"

        # Inject intelligence (severity, exploitability, remediation)
        for item in items:
            kb = VULN_KB.get(item.get("type"), {})
            item["Severity"] = kb.get("severity", "Unknown")
            item["Exploitability"] = kb.get("exploitability", "Unknown")
            item["Remediation"] = kb.get("remediation", "Not defined")

        # Build table
        headers = "".join(f"<th>{k}</th>" for k in items[0].keys())
        rows = ""

        for item in items:
            rows += "<tr>" + "".join(f"<td>{v}</td>" for v in item.values()) + "</tr>"

        return f"<table><tr>{headers}</tr>{rows}</table>"
