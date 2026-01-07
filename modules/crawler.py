"""
Smart Web Crawler
-----------------
Discovers internal pages and parameterized URLs for security scanning.

کراولر هوشمند برای پیدا کردن صفحات داخلی و URLهای دارای پارامتر
که بعداً به موتورهای SQLi / XSS / IDOR داده می‌شوند.
"""

import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import time


class SmartCrawler:
    def __init__(self, base_url, max_pages=50, delay=0):
        """
        base_url  → Target website
        max_pages → Crawl limit
        delay     → Delay between requests (rate‑limit)

        base_url  آدرس هدف
        max_pages حداکثر تعداد صفحات
        delay     مکث بین درخواست‌ها برای جلوگیری از بلاک شدن
        """
        self.base_url = base_url
        self.domain = urlparse(base_url).netloc
        self.max_pages = max_pages
        self.delay = delay

        # Tracking visited pages
        self.visited = set()

        # All discovered pages
        self.urls = set()

        # URLs that contain query parameters (good for injection)
        self.param_urls = set()

        # Shared HTTP session
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "VulnWeb-Lite/1.0"
        })

    # ---------------- Public API ----------------

    def crawl(self):
        """
        Starts crawling from base_url

        عملیات کراول از base_url شروع می‌شود
        """
        self._crawl_page(self.base_url)

        return {
            "urls": list(self.urls),
            "param_urls": list(self.param_urls)
        }

    # ---------------- Internal Engine ----------------

    def _crawl_page(self, url):
        """
        Recursively crawls pages inside the same domain.

        صفحات داخلی دامنه را به صورت بازگشتی کراول می‌کند
        """

        # Stop conditions
        if url in self.visited:
            return
        if len(self.visited) >= self.max_pages:
            return

        self.visited.add(url)

        try:
            resp = self.session.get(url, timeout=6)
        except Exception:
            return

        # Only parse HTML
        if "text/html" not in resp.headers.get("Content-Type", ""):
            return

        self.urls.add(url)

        # Save parameterized URLs for injection testing
        if "?" in url:
            self.param_urls.add(url)

        soup = BeautifulSoup(resp.text, "html.parser")

        for link in soup.find_all("a", href=True):
            next_url = urljoin(url, link["href"])
            parsed = urlparse(next_url)

            # Stay inside target domain
            if parsed.netloc != self.domain:
                continue

            # Normalize URL (remove fragments, keep query)
            clean_url = parsed.scheme + "://" + parsed.netloc + parsed.path
            if parsed.query:
                clean_url += "?" + parsed.query

            self._crawl_page(clean_url)

        # Respect rate limiting
        if self.delay > 0:
            time.sleep(self.delay)
