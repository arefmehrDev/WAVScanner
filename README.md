Overview | معرفی

WAVScanner is a modular Python‑based web application security scanner designed to discover common and critical web vulnerabilities with minimal noise and high efficiency.

WAVScanner یک اسکنر امنیتی وب هوشمند و ماژولار است که برای شناسایی آسیب‌پذیری‌های رایج وب طراحی شده و تمرکز آن روی دقت، سرعت و معماری حرفه‌ای است.
__________________________________________________

🔥 Features | قابلیت‌ها
Feature	توضیح
🕷 Smart Crawler	خزیدن هوشمند سایت و استخراج URLها و پارامترهای قابل تست
🧾 Form Analyzer	شناسایی فرم‌های HTML (Login, Search, Generic)
💉 SQL Injection Scanner	تست تزریق SQL روی URLها و فرم‌ها با payloadهای تطبیقی
🧨 XSS Scanner	کشف XSS بازتابی از طریق URL و فرم‌ها
🔐 IDOR Detection	تشخیص دسترسی غیرمجاز به منابع با تغییر Object ID
🔐 CSRF Detection	بررسی نبود یا ضعف CSRF Token در فرم‌های حساس
📂 LFI / RFI Scanner	شناسایی Local & Remote File Inclusion از طریق پارامترها
🔄 Open Redirect	کشف پارامترهای قابل سوءاستفاده برای هدایت کاربر
🛡 Security Headers	بررسی هدرهای امنیتی HTTP مهم
📁 Sensitive Files	شناسایی فایل‌های پیکربندی و بکاپ‌های در دسترس
📊 Risk Scoring Engine	محاسبه ریسک کل سایت بر اساس شدت هر آسیب‌پذیری
📈 Progress Bar + ETA	نمایش درصد پیشرفت و زمان باقی‌مانده اسکن
📄 HTML & JSON Report	گزارش حرفه‌ای مناسب ارائه به مشتری یا GitHub
__________________________________________________

🏗 Architecture | معماری برنامه
main.py
   │
   ├── crawler.py          → Smart website crawler
   ├── forms.py            → HTML form analyzer
   ├── sqli.py             → SQL Injection engine
   ├── xss.py              → XSS engine
   ├── idor.py             → IDOR detection
   ├── csrf.py             → CSRF token analyzer
   ├── lfi_rfi.py          → Local & Remote File Inclusion scanner
   ├── headers.py          → Security headers checker
   ├── open_redirect.py   → Open redirect scanner
   ├── sensitive_files.py → Sensitive file exposure
   ├── profiles.py        → Scan behavior profiles
   ├── report.py          → HTML + JSON reporting engine
   └── ui.py               → CLI interface, colors & risk scoring

🧠 Design Philosophy

Each scanner is fully isolated and controlled by main.py.
Scan behavior (speed, payloads, aggressiveness) is dynamically controlled by Scan Profiles.

هر ماژول به صورت مستقل کار می‌کند و main.py آن‌ها را هماهنگ می‌کند.
پروفایل‌های اسکن تعیین می‌کنند که برنامه چقدر تهاجمی، سریع یا مخفیانه عمل کند.
__________________________________________________

Scan Profiles | پروفایل‌های اسکن
Mode	Description
Quick	سریع و کم‌مصرف
Normal	متعادل
Deep	تهاجمی و دقیق
Stealth	آهسته و مخفی
__________________________________________________

رفتار هر ماژول در هر پروفایل
🔍 Smart Crawler
Profile	رفتار
Quick	25 صفحه – بدون delay
Normal	60 صفحه – delay کم
Deep	150 صفحه – delay متوسط
Stealth	40 صفحه – delay زیاد

➡ Stealth باعث می‌شود IDS وب‌سایت تحریک نشود
➡ Deep تقریباً کل سایت را می‌خزد
__________________________________________________

SQL Injection Engine
Profile	Payloads
Quick	' OR '1'='1, '--
Normal	+ OR 1=1--
Deep	+ bypass + quote tricks
Stealth	فقط payloadهای ساده

➡ Deep Scan حتی WAFهای ضعیف را هم دور می‌زند
➡ Stealth فقط تست‌های safe انجام می‌دهد
__________________________________________________

XSS Engine
Profile	Payloads
Quick	<x>
Normal	<x>, <xss>
Deep	+ <script>x</script>
Stealth	فقط <x>

➡ Deep = کشف فیلترهای bypass شده
➡ Stealth = بدون trigger کردن IDS
__________________________________________________

IDOR Engine
Profile	Test IDs
Quick	1,2
Normal	1,2,10
Deep	1,2,10,50,100,999
Stealth	فقط 1,2

➡ Deep Scan brute-forces object references
➡ Stealth فقط تغییرات minimal
__________________________________________________

CSRF Engine
Profile	رفتار
Quick	فقط بررسی وجود token
Normal	بررسی token + hidden fields
Deep	بررسی entropy، طول، reuse
Stealth	فقط passive check

➡ Deep تشخیص می‌دهد token ضعیف است یا نه
__________________________________________________

LFI / RFI
Profile	Payloads
Quick	../../etc/passwd
Normal	+ ../etc/passwd
Deep	+ Windows + RFI
Stealth	فقط LFI سبک

➡ Deep حتی Remote File Include را تست می‌کند
__________________________________________________

Open Redirect

همه پروفایل‌ها تست می‌کنند ولی:

Profile	رفتار
Stealth	فقط یک تست
Deep	روی همه پارامترها
__________________________________________________

Sensitive Files
Profile	رفتار
Quick	فقط .env, config.php
Normal	5 فایل
Deep	همه فایل‌ها
Stealth	فقط 2 فایل
__________________________________________________

Security Headers

همه پروفایل‌ها:

Passive → فقط یک request
__________________________________________________

How to Run | نحوه اجرا
1-
pip install -r requirements.txt
python main.py
2-
Enter target:
Target URL: https://example.com
3-
Select profile:

[1] Quick Scan
[2] Normal Scan
[3] Deep Scan
[4] Stealth Scan
__________________________________________________

📊 Sample Output | نمونه خروجی

Terminal:

SQLI: 3
XSS: 2
IDOR: 1
TOTAL RISK SCORE: 46
__________________________________________________