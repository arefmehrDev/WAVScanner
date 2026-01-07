"""
Form Analyzer
-------------
Extracts and classifies HTML forms from crawled pages.

این ماژول فرم‌های HTML را استخراج و نوع آن‌ها (login, search, generic)
را تشخیص می‌دهد تا موتورهای XSS و SQLi روی آن‌ها تست انجام دهند.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin


class FormAnalyzer:
    def __init__(self, base_url):
        """
        base_url → Target root URL

        آدرس پایه سایت برای resolve کردن action فرم‌ها
        """
        self.base_url = base_url

        # Shared HTTP session
        # استفاده از Session برای پایداری و سرعت
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

    # ---------------- Main Interface ----------------

    def analyze(self, urls):
        """
        Receives a list of URLs and extracts all HTML forms.

        لیستی از URL ها می‌گیرد و همه فرم‌های HTML را استخراج می‌کند
        """
        forms = []

        for url in urls:
            try:
                r = self.session.get(url, timeout=6)
            except Exception:
                continue

            # Only parse HTML responses
            # فقط صفحات HTML پردازش می‌شوند
            if "text/html" not in r.headers.get("Content-Type", ""):
                continue

            soup = BeautifulSoup(r.text, "html.parser")

            for form in soup.find_all("form"):
                parsed = self._parse_form(form, url)
                if parsed:
                    forms.append(parsed)

        return forms

    # ---------------- Form Parsing ----------------

    def _parse_form(self, form, page_url):
        """
        Converts a <form> tag into structured data.

        یک تگ <form> را به داده ساختاریافته تبدیل می‌کند
        """
        action = form.get("action")
        method = form.get("method", "get").lower()

        # Resolve relative URLs
        # آدرس action را به URL کامل تبدیل می‌کند
        target = urljoin(page_url, action) if action else page_url

        inputs = []
        hidden = []

        for tag in form.find_all("input"):
            name = tag.get("name")
            if not name:
                continue

            field_type = tag.get("type", "text").lower()

            if field_type == "hidden":
                hidden.append(name)
            else:
                inputs.append({
                    "name": name,
                    "type": field_type
                })

        # Determine form type (login, search, generic)
        # تشخیص نوع فرم
        form_type = self._classify(inputs)

        return {
            "page": page_url,
            "action": target,
            "method": method,
            "inputs": inputs,
            "hidden_fields": hidden,
            "type": form_type
        }

    # ---------------- Form Classification ----------------

    def _classify(self, inputs):
        """
        Attempts to identify the purpose of a form.

        تشخیص می‌دهد فرم برای login است یا search یا معمولی
        """
        names = [i["name"].lower() for i in inputs]

        # Login forms usually have password fields
        # فرم لاگین معمولاً فیلد پسورد دارد
        if any("pass" in n for n in names):
            return "login"

        # Search forms usually have q or search
        # فرم‌های جستجو معمولاً q یا search دارند
        if any(n == "q" or "search" in n for n in names):
            return "search"

        return "generic"
