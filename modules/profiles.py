"""
Scan Profiles
-------------
Defines how aggressive, stealthy or deep a scan should be.

این فایل پروفایل‌های اسکن را تعریف می‌کند:
هر پروفایل تعیین می‌کند چند صفحه کراول شود،
با چه سرعتی درخواست ارسال شود،
و شدت payload ها چقدر باشد.
"""


class ScanProfile:
    def __init__(self, name, description, max_pages, delay, payload_intensity):
        """
        name              → Profile display name
        description       → What this profile does
        max_pages         → Crawl depth
        delay             → Delay between HTTP requests
        payload_intensity → low / medium / high

        name              نام پروفایل
        description       توضیح کارکرد
        max_pages         تعداد صفحات کراول
        delay             مکث بین درخواست‌ها
        payload_intensity شدت حملات
        """
        self.name = name
        self.description = description
        self.max_pages = max_pages
        self.delay = delay
        self.payload_intensity = payload_intensity

    def summary(self):
        """
        Returns a human readable description
        """
        return f"{self.name} | pages={self.max_pages}, delay={self.delay}s, payloads={self.payload_intensity}"


# ---------------- Predefined Profiles ----------------

PROFILES = {
    "1": ScanProfile(
        "Quick Scan",
        "Fast scan with minimal requests. Good for quick checks.",
        max_pages=25,
        delay=0,
        payload_intensity="low"
    ),
    "2": ScanProfile(
        "Normal Scan",
        "Balanced scan for general vulnerability discovery.",
        max_pages=60,
        delay=0.2,
        payload_intensity="medium"
    ),
    "3": ScanProfile(
        "Deep Scan",
        "Aggressive deep scan with many payloads and pages.",
        max_pages=150,
        delay=0.4,
        payload_intensity="high"
    ),
    "4": ScanProfile(
        "Stealth Scan",
        "Low-noise scan with delays to avoid detection systems.",
        max_pages=40,
        delay=1.2,
        payload_intensity="low"
    )
}


def get_profile(choice):
    """
    Returns selected profile or None
    """
    return PROFILES.get(choice)
