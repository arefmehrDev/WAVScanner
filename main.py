"""
VulnWeb‑Detect — Main Controller
-----------------------------
Coordinates crawling, scanning engines, reporting and UX.

این فایل مغز ابزار است:
همه ماژول‌ها را به هم متصل می‌کند و روند اسکن را مدیریت می‌کند.
"""

import sys
import time

# -------- Import all modules from /modules --------
from modules.ui import banner, choose_profile, show_summary
from modules.profiles import get_profile
from modules.crawler import SmartCrawler
from modules.forms import FormAnalyzer
from modules.sqli import SQLiEngine
from modules.idor import IDOREngine
from modules.xss import XSSEngine
from modules.csrf import CSRFScanner
from modules.lfi_rfi import LFIRFIScanner
from modules.headers import SecurityHeaders
from modules.open_redirect import OpenRedirectScanner
from modules.sensitive_files import SensitiveFileScanner
from modules.report import ReportEngine


# ---------------- Progress Bar + ETA ----------------

class Progress:
    """
    Smart progress bar with dynamic ETA based on real execution speed
    """
    def __init__(self, total):
        self.total = max(total, 1)
        self.done = 0
        self.start = time.time()
        self.times = []

    def step(self):
        now = time.time()

        # Record time between steps
        if self.done > 0:
            self.times.append(now - self.last)
            if len(self.times) > 20:   # moving window
                self.times.pop(0)

        self.last = now
        self.done += 1

        percent = min((self.done / self.total) * 100, 100)

        # Dynamic ETA
        if self.times:
            avg = sum(self.times) / len(self.times)
            eta = avg * (self.total - self.done)
        else:
            eta = 0

        bar = "█" * int(percent / 3.3)
        sys.stdout.write(
            f"\r[{bar:<30}] {percent:5.1f}% | ETA {int(eta)}s"
        )
        sys.stdout.flush()

    def finish(self):
        print("\n")


# ---------------- Main Pipeline ----------------

def main():

    # -------- Banner --------
    banner()

    # -------- Target Input --------
    target = input("Target URL: ").strip()
    if not target.startswith("http"):
        target = "http://" + target

    # -------- Profile Selection --------
    profile_choice = choose_profile()
    profile = get_profile(profile_choice)

    print(f"\nSelected Profile → {profile.name}")
    print(profile.description)
    print("")

    # -------- Crawling --------
    crawler = SmartCrawler(target, profile.max_pages, profile.delay)
    crawl_data = crawler.crawl()
    urls = crawl_data["urls"]
    param_urls = crawl_data["param_urls"]

    print(f"Discovered {len(urls)} pages and {len(param_urls)} parameterized URLs\n")

    # -------- Form Discovery --------
    forms = FormAnalyzer(target).analyze(urls)
    print(f"Discovered {len(forms)} HTML forms\n")

    # -------- Progress Calculation --------
    # SQLi: URL + forms
    # XSS: URL + forms
    # IDOR: URLs
    # Headers + Redirect + Sensitive + Reports
    total_tasks = len(param_urls)*4 + len(forms)*2 + 8
    progress = Progress(total_tasks)

    # -------- Report Engine --------
    report = ReportEngine(target)

    # -------- SQL Injection --------
    sqli = SQLiEngine(profile.payload_intensity)
    sqli_results = []

    for url in param_urls:
        sqli_results += sqli.test_single_url(url)
        progress.step()

    for form in forms:
        sqli_results += sqli.test_single_form(form)
        progress.step()

    report.add_sqli(sqli_results)

    # -------- IDOR --------
    idor = IDOREngine(profile)
    idor_results = []

    for url in param_urls:
        idor_results += idor.test_single_url(url)
        progress.step()

    report.add_idor(idor_results)

    # -------- XSS --------
    xss = XSSEngine(profile)
    xss_results = []

    for url in param_urls:
        xss_results += xss.test_single_url(url)
        progress.step()

    for form in forms:
        xss_results += xss.test_single_form(form)
        progress.step()

    report.add_xss(xss_results)

    # --------------------- CSRF Engine ---------------------
    csrf = CSRFScanner(profile)
    csrf_results = csrf.scan(forms)
    progress.step()
    report.add_csrf(csrf_results)

    # --------------------- LFI / RFI ---------------------
    lfi = LFIRFIScanner(profile)
    lfi_results = lfi.scan(param_urls)
    progress.step()
    report.add_lfi_rfi(lfi_results)


    # -------- Passive Scanners --------
    headers = SecurityHeaders().scan(target)
    progress.step()

    redirects = OpenRedirectScanner().scan(param_urls)
    progress.step()

    sensitive = SensitiveFileScanner().scan(target)
    progress.step()

    report.add_headers(headers)
    report.add_open_redirect(redirects)
    report.add_sensitive_files(sensitive)

    # -------- Save Reports --------
    report.save_json()
    progress.step()
    report.save_html()

    progress.step()
    progress.total = progress.done
    progress.step()
    progress.finish()

    # -------- CLI Summary --------
    results = {
        "sqli": sqli_results,
        "idor": idor_results,
        "xss": xss_results,
        "headers": headers,
        "open_redirect": redirects,
        "csrf": csrf_results,
        "lfi_rfi": lfi_results,
        "sensitive_files": sensitive
    }

    show_summary(results)


# -------- Entry Point --------
if __name__ == "__main__":
    main()
