"""
XSS Detection Engine
-------------------
Detects Reflected Cross‑Site Scripting (XSS) vulnerabilities by
injecting harmless payloads and checking if they are reflected
in the server response.

این ماژول بررسی می‌کند آیا ورودی کاربر بدون فیلتر در پاسخ
بازتاب داده می‌شود یا نه، که نشانه XSS است.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class XSSEngine:
    def __init__(self, profile):
        """
        profile → ScanProfile object
        Determines how many payloads are used.

        پروفایل تعیین می‌کند تست سبک یا سنگین باشد
        """
        self.profile = profile

        # Persistent HTTP session
        # استفاده از Session برای سرعت و ثبات درخواست‌ها
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # Load payloads based on scan intensity
        # تعیین payload ها بر اساس شدت اسکن
        if profile.payload_intensity == "low":
            self.payloads = ["<x>"]
        elif profile.payload_intensity == "high":
            self.payloads = ["<x>", "<xss>", "<script>x</script>"]
        else:
            self.payloads = ["<x>", "<xss>"]

    # ---------------- URL‑based XSS ----------------

    def test_single_url(self, url):
        """
        Tests URL query parameters for reflected XSS.

        پارامترهای URL را برای XSS بررسی می‌کند
        """
        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param in params:
            for payload in self.payloads:
                test_url = self._inject(url, param, payload)
                resp = self._send(test_url)

                # If payload is reflected in response → possible XSS
                # اگر payload در پاسخ دیده شود → احتمال XSS
                if resp and payload in resp.text:
                    findings.append({
                        "type": "Reflected XSS",
                        "url": url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": "Payload reflected in response"
                    })
                    break

        return findings

    # ---------------- Form‑based XSS ----------------

    def test_single_form(self, form):
        """
        Tests HTML forms for reflected XSS.

        فرم‌های HTML را برای XSS بررسی می‌کند
        """
        findings = []

        for field in form["inputs"]:
            for payload in self.payloads:
                data = {field["name"]: payload}
                resp = self._submit(form, data)

                if resp and payload in resp.text:
                    findings.append({
                        "type": "Reflected XSS",
                        "url": form["action"],
                        "parameter": field["name"],
                        "payload": payload,
                        "evidence": "Payload reflected in response"
                    })
                    break

        return findings

    # ---------------- Helper Functions ----------------

    def _inject(self, url, param, value):
        """
        Injects a payload into a URL parameter.

        یک payload را در پارامتر URL تزریق می‌کند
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
        Submits a form using correct HTTP method.

        ارسال فرم با متد صحیح
        """
        try:
            if form["method"].lower() == "post":
                return self.session.post(form["action"], data=data, timeout=6)
            else:
                return self.session.get(form["action"], params=data, timeout=6)
        except Exception:
            return None
