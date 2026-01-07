"""
Open Redirect Scanner
---------------------
Detects URL parameters that allow external redirection.

این ماژول بررسی می‌کند که آیا پارامترهای URL اجازه
ریدایرکت به دامنه خارجی را می‌دهند یا نه.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class OpenRedirectScanner:
    def __init__(self):
        """
        Initializes HTTP session and test redirect target
        """
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # External domain used to detect redirection
        # دامنه خارجی برای تست open redirect
        self.test_target = "https://example.com"

    # ---------------- Main Scan ----------------

    def scan(self, param_urls):
        """
        Scans parameterized URLs for open redirect issues.

        URLهای دارای پارامتر را برای Open Redirect بررسی می‌کند
        """
        findings = []

        for url in param_urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            for param in params:
                test_url = self._inject(url, param, self.test_target)

                if self._is_redirecting(test_url):
                    findings.append({
                        "type": "Open Redirect",
                        "severity": "Medium",
                        "url": url,
                        "parameter": param,
                        "evidence": f"Redirected to {self.test_target}"
                    })

        return findings

    # ---------------- Helpers ----------------

    def _inject(self, url, param, value):
        """
        Replaces a parameter value in the URL.

        مقدار یک پارامتر را در URL تغییر می‌دهد
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        params[param] = value

        new_query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _is_redirecting(self, url):
        """
        Sends request without following redirects
        and checks Location header.

        درخواست بدون دنبال کردن redirect ارسال می‌کند
        و هدر Location را بررسی می‌کند
        """
        try:
            r = self.session.get(url, allow_redirects=False, timeout=6)

            if r.status_code in [301, 302, 303, 307, 308]:
                location = r.headers.get("Location", "")
                return self.test_target in location

        except Exception:
            return False

        return False
