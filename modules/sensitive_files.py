"""
Sensitive File Scanner
----------------------
Checks for exposed configuration and backup files.

این ماژول بررسی می‌کند آیا فایل‌های حساس
مثل .env یا backup یا config روی وب قابل دسترس هستند یا نه.
"""

import requests
from urllib.parse import urljoin


class SensitiveFileScanner:
    def __init__(self):
        """
        Initializes HTTP session and target file list
        """
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # Common sensitive files attackers look for
        # لیست فایل‌های حساس رایج
        self.files = [
            ".env",
            "config.php",
            "config.json",
            "backup.zip",
            "database.sql",
            ".git/config",
            "web.config",
            "settings.py",
            ".htaccess",
            "docker-compose.yml"
        ]

    # ---------------- Main Scan ----------------

    def scan(self, base_url):
        """
        Tries to access common sensitive files.

        سعی می‌کند فایل‌های حساس را از طریق HTTP دریافت کند
        """
        findings = []

        for filename in self.files:
            url = urljoin(base_url.rstrip("/") + "/", filename)

            try:
                response = self.session.get(url, timeout=6)
            except Exception:
                continue

            if response.status_code == 200 and len(response.text.strip()) > 0:
                findings.append({
                    "type": "Sensitive File Exposed",
                    "severity": "High",
                    "url": url,
                    "evidence": "File is accessible via HTTP"
                })

        return findings
