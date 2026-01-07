import requests

class CSRFScanner:
    """
    CSRF protection analyzer
    Detects missing or weak CSRF tokens in HTML forms
    """

    def __init__(self, profile):
        self.profile = profile
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # شدت اسکن بر اساس پروفایل
        if profile.payload_intensity == "low":
            self.strict = False
        elif profile.payload_intensity == "high":
            self.strict = True
        else:
            self.strict = True

    def scan(self, forms):
        """
        Analyze extracted forms and check CSRF protection
        """
        findings = []

        for form in forms:
            # فقط فرم‌های حساس بررسی می‌شوند
            if form["type"] not in ["login", "generic"]:
                continue

            tokens = self._find_csrf_tokens(form)

            # اگر هیچ توکنی نبود
            if not tokens:
                findings.append({
                    "type": "CSRF",
                    "url": form["action"],
                    "risk": "High",
                    "evidence": "No CSRF token found in form",
                    "form_type": form["type"]
                })
                continue

            # بررسی کیفیت توکن‌ها (در حالت strict)
            if self.strict:
                for t in tokens:
                    if len(t) < 8:
                        findings.append({
                            "type": "CSRF",
                            "url": form["action"],
                            "risk": "Medium",
                            "evidence": f"Weak CSRF token detected: '{t}'",
                            "form_type": form["type"]
                        })

        return findings

    # ---------------- Internal Helpers ----------------
    def _find_csrf_tokens(self, form):
        """
        Extract possible CSRF tokens from hidden fields
        """
        tokens = []

        for name in form["hidden_fields"]:
            lname = name.lower()
            if "csrf" in lname or "token" in lname or "auth" in lname:
                tokens.append(name)

        return tokens
