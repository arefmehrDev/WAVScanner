"""
SQL Injection Engine
--------------------
Performs safe detection of SQL Injection vulnerabilities by
injecting payloads into URL parameters and HTML form fields
and looking for database error patterns.

این ماژول سعی می‌کند تزریق SQL را با بررسی پیام‌های خطای دیتابیس
یا رفتار غیرعادی سرور تشخیص دهد.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class SQLiEngine:
    def __init__(self, intensity="medium"):
        """
        intensity → "low" | "medium" | "high"
        Determines how many payloads are used.

        شدت اسکن تعیین می‌کند چه تعداد payload برای تست استفاده شود
        """
        self.intensity = intensity

        # Use a persistent HTTP session for performance
        # استفاده از Session برای افزایش سرعت و مدیریت هدرها
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        self.payloads = self._load_payloads()

    # ---------------- Payload Profiles ----------------

    def _load_payloads(self):
        """
        Loads payloads based on scan intensity.

        لیست payloadها بر اساس پروفایل اسکن تعیین می‌شود
        """
        if self.intensity == "low":
            return ["' OR '1'='1", "'--"]
        elif self.intensity == "high":
            return [
                "' OR '1'='1",
                "'--",
                "' OR 1=1--",
                "' OR 'a'='a",
                "\" OR \"1\"=\"1",
                "') OR ('1'='1"
            ]
        else:  # medium
            return ["' OR '1'='1", "'--", "' OR 1=1--"]

    # ---------------- URL Testing ----------------

    def test_single_url(self, url):
        """
        Tests a URL for SQL injection vulnerabilities.

        یک URL را برای آسیب‌پذیری SQLi بررسی می‌کند
        """
        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param in params:
            for payload in self.payloads:
                test_url = self._inject(url, param, payload)
                resp = self._send(test_url)

                # If response contains SQL error patterns → possible SQLi
                # اگر پیام خطای SQL دیده شود → احتمال SQLi
                if resp and self._is_vulnerable(resp.text):
                    findings.append({
                        "type": "SQL Injection",
                        "url": url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": "Database error pattern detected"
                    })
                    break  # Stop testing this parameter after first hit

        return findings

    # ---------------- Form Testing ----------------

    def test_single_form(self, form):
        """
        Tests a single HTML form for SQL Injection.

        یک فرم HTML را برای SQLi بررسی می‌کند
        """
        findings = []

        for field in form["inputs"]:
            for payload in self.payloads:
                data = {field["name"]: payload}
                resp = self._submit(form, data)

                if resp and self._is_vulnerable(resp.text):
                    findings.append({
                        "type": "SQL Injection",
                        "url": form["action"],
                        "parameter": field["name"],
                        "payload": payload,
                        "evidence": "Database error pattern detected"
                    })
                    break

        return findings

    # ---------------- Detection Logic ----------------

    def _is_vulnerable(self, text):
        """
        Checks if the response contains common SQL error messages.

        بررسی وجود خطاهای رایج دیتابیس در پاسخ سرور
        """
        errors = [
            "sql syntax",
            "mysql",
            "syntax error",
            "unclosed quotation",
            "quoted string not properly terminated",
            "odbc",
            "sqlite"
        ]

        text = text.lower()
        return any(err in text for err in errors)

    # ---------------- Helper Functions ----------------

    def _inject(self, url, param, value):
        """
        Injects a payload into a query parameter.

        مقدار payload را در پارامتر URL تزریق می‌کند
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        params[param] = value
        new_query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _send(self, url):
        """
        Sends GET request safely.

        ارسال درخواست GET با مدیریت خطا
        """
        try:
            return self.session.get(url, timeout=6)
        except Exception:
            return None

    def _submit(self, form, data):
        """
        Submits a form safely using GET or POST.

        ارسال فرم با متد مناسب و مدیریت خطا
        """
        try:
            if form["method"].lower() == "post":
                return self.session.post(form["action"], data=data, timeout=6)
            else:
                return self.session.get(form["action"], params=data, timeout=6)
        except Exception:
            return None
