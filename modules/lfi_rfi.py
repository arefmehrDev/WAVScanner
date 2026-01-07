import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


class LFIRFIScanner:
    def __init__(self, profile):
        self.profile = profile
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

        # Payloads based on scan intensity
        if profile.payload_intensity == "low":
            self.lfi_payloads = ["../../etc/passwd"]
            self.rfi_payloads = []
        elif profile.payload_intensity == "high":
            self.lfi_payloads = [
                "../../etc/passwd",
                "../../../../etc/passwd",
                "../etc/passwd",
                "../../windows/win.ini"
            ]
            self.rfi_payloads = ["http://example.com"]
        else:
            self.lfi_payloads = ["../../etc/passwd", "../etc/passwd"]
            self.rfi_payloads = []

    def scan(self, param_urls):
        findings = []

        for url in param_urls:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            for param in params:
                for payload in self.lfi_payloads:
                    test_url = self._inject(url, param, payload)
                    resp = self._send(test_url)

                    if resp and self._is_lfi(resp.text):
                        findings.append({
                            "type": "LFI",
                            "url": url,
                            "parameter": param,
                            "payload": payload,
                            "evidence": "File inclusion detected"
                        })
                        break

                for payload in self.rfi_payloads:
                    test_url = self._inject(url, param, payload)
                    resp = self._send(test_url)

                    if resp and resp.status_code == 200:
                        findings.append({
                            "type": "RFI",
                            "url": url,
                            "parameter": param,
                            "payload": payload,
                            "evidence": "Remote file included"
                        })
                        break

        return findings

    def _is_lfi(self, text):
        indicators = [
            "root:x",
            "[extensions]",
            "daemon:",
            "bin/bash",
            "windows"
        ]
        text = text.lower()
        return any(i in text for i in indicators)

    def _inject(self, url, param, value):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        params[param] = value
        new_query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _send(self, url):
        try:
            return self.session.get(url, timeout=6)
        except:
            return None
