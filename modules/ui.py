"""
CLI User Interface
-----------------
Handles banners, profile selection and scan summaries.

این فایل رابط خط فرمان ابزار را مدیریت می‌کند:
بنر، انتخاب پروفایل، و خلاصه نتایج اسکن.
"""

from modules.profiles import PROFILES


# ---------------- Terminal Colors ----------------

class Colors:
    RED = "\033[91m"       # High severity
    YELLOW = "\033[93m"    # Medium severity
    BLUE = "\033[94m"      # Info / Low
    GREEN = "\033[92m"     # Secure
    CYAN = "\033[96m"
    RESET = "\033[0m"


# ---------------- Banner ----------------

def banner():
    print(f"""
{Colors.CYAN}
==========================================================
Web Application Vulnerability Scanner   |   WAVScanner 
==========================================================
{Colors.RESET}
    """)


# ---------------- Profile Selection ----------------

def choose_profile():
    """
    Displays available scan profiles and returns the chosen one.
    """

    print("\nAvailable Scan Profiles:\n")

    for key, profile in PROFILES.items():
        print(f"{Colors.YELLOW}[{key}]{Colors.RESET} {profile.name}")
        print(f"    {profile.description}")
        print(f"    Pages: {profile.max_pages} | Delay: {profile.delay}s | Payloads: {profile.payload_intensity}")
        print("")

    while True:
        choice = input("Select scan profile: ").strip()
        if choice in PROFILES:
            selected = PROFILES[choice]
            print(f"\nSelected profile → {Colors.GREEN}{selected.summary()}{Colors.RESET}\n")
            return choice
        print(f"{Colors.RED}Invalid choice. Please try again.{Colors.RESET}")


# ---------------- Scan Summary ----------------

def show_summary(results):
    """
    Displays severity‑aware summary after scan.
    """

    print("\n================= Scan Summary =================")

    # Risk scoring model
    # مدل امتیازدهی ریسک
    severity = {
        "sqli": (10, Colors.RED),
        "idor": (10, Colors.RED),
        "xss": (8, Colors.YELLOW),
        "open_redirect": (5, Colors.BLUE),
        "sensitive_files": (8, Colors.RED),
        "csrf": (8, Colors.YELLOW),
        "lfi_rfi": (9, Colors.RED),
        "headers": (2, Colors.GREEN)
    }

    total_score = 0

    for key, findings in results.items():
        score, color = severity.get(key, (1, Colors.RESET))
        count = len(findings)
        total_score += score * count

        print(f"{color}{key.upper():18}: {count} findings (risk {score * count}){Colors.RESET}")

    print("------------------------------------------------")
    print(f"{Colors.YELLOW}TOTAL RISK SCORE:{Colors.RESET} {total_score}")

    if total_score == 0:
        print(f"{Colors.GREEN}Target appears secure.{Colors.RESET}")
    elif total_score < 30:
        print(f"{Colors.YELLOW}Low to moderate risk detected.{Colors.RESET}")
    else:
        print(f"{Colors.RED}High risk vulnerabilities detected!{Colors.RESET}")

    print("Reports saved as scan_report.json and scan_report.html")
    print("=================================================\n")
