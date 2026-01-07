"""
IDOR Engine
---------------
Detects Insecure Direct Object Reference vulnerabilities by
testing numeric parameters with different object IDs.

این ماژول تلاش می‌کند بررسی کند آیا تغییر دادن پارامترهای عددی
مثل user_id یا account_id باعث دسترسی غیرمجاز می‌شود یا نه.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class IDOREngine:
    def __init__(self, profile):
        """
        profile → ScanProfile object
        Used to adjust how aggressive the IDOR tests are

        profile تعیین می‌کند که تست‌ها سبک باشند یا عمیق
        """
        self.profile = profile

        # Reusable HTTP session for performance
        # استفاده از session برای سرعت و هدرهای مشترک
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # Decide which object IDs to test based on scan profile
        # تعیین شدت تست بر اساس پروفایل
        if profile.payload_intensity == "low":
            self.tests = [1, 2]
        elif profile.payload_intensity == "high":
            self.tests = [1, 2, 10, 50, 100, 999]
        else:  # medium
            self.tests = [1, 2, 10]

    def test_single_url(self, url):
        """
        Tests a single URL for possible IDOR issues.
        Only numeric parameters are tested.

        یک URL را برای وجود آسیب‌پذیری IDOR بررسی می‌کند
        """
        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        # Iterate through each query parameter
        # بررسی تک تک پارامترها
        for param in params:
            original = params[param][0]

            # Only test numeric IDs (common IDOR pattern)
            # فقط پارامترهای عددی بررسی می‌شوند
            if not original.isdigit():
                continue

            for value in self.tests:
                test_url = self._inject(url, param, str(value))
                resp = self._send(test_url)

                # If server still returns 200 OK, access might not be restricted
                # اگر سرور 200 برگرداند، احتمال IDOR وجود دارد
                if resp and resp.status_code == 200:
                    findings.append({
                        "type": "IDOR",
                        "url": url,
                        "parameter": param,
                        "tested_value": value,
                        "evidence": "Server returned 200 OK for modified object ID"
                    })
                    break  # Avoid flooding same parameter

        return findings

    # ---------------- Helper Functions ----------------

    def _inject(self, url, param, value):
        """
        Replaces a parameter value inside the URL.

        مقدار یک پارامتر را در URL جایگزین می‌کند
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        params[param] = value
        new_query = urlencode(params, doseq=True)

        return urlunparse(parsed._replace(query=new_query))

    def _send(self, url):
        """
        Sends HTTP request safely with timeout.

        ارسال درخواست HTTP با مدیریت خطا
        """
        try:
            return self.session.get(url, timeout=6)
        except Exception:
            return None
