"""
Security Headers Scanner
------------------------
Checks if important HTTP security headers are missing.

بررسی می‌کند که هدرهای امنیتی مهم در پاسخ HTTP وجود دارند یا نه.
نبود این هدرها معمولاً منجر به XSS, Clickjacking, MIME sniffing و … می‌شود.
"""

import requests


class SecurityHeaders:
    def __init__(self):
        """
        Initializes HTTP session and required headers list
        """
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # Industry‑standard security headers
        # هدرهای امنیتی استاندارد وب
        self.required_headers = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy"
        ]

    # ---------------- Main Scan ----------------

    def scan(self, url):
        """
        Sends a request and checks response headers.

        یک درخواست به URL می‌فرستد و هدرهای امنیتی را بررسی می‌کند
        """
        try:
            response = self.session.get(url, timeout=6)
        except Exception:
            return []

        findings = []

        for header in self.required_headers:
            if header not in response.headers:
                findings.append({
                    "type": "Missing Security Header",
                    "severity": "Medium",
                    "url": url,
                    "header": header,
                    "evidence": "Header not present in HTTP response"
                })

        return findings
