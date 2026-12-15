<div align="center">

<p><a href="README.md"><strong>English</strong></a> · <strong>فارسی</strong></p>

<p dir="rtl"><a href="#get-started"><strong>دانلود</strong></a> · <a href="#features"><strong>قابلیت‌ها</strong></a> · <a href="#screenshots"><strong>تصاویر</strong></a> · <a href="#safety"><strong>ایمنی</strong></a> · <a href="#faq"><strong>سؤالات متداول</strong></a> · <a href="#verify"><strong>بررسی فایل‌ها</strong></a> · <a href="#build"><strong>ساخت از کد منبع</strong></a></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-fa-dark.svg">
  <img src="assets/readme/hero-fa-light.svg" alt="Revifox: بهینه‌سازی بر پایهٔ داده. عوامل احتمالی کندی سیستم و تغییرات پیشنهادی را بررسی کنید و پیش از اعمال تغییرات، آن‌ها را تأیید کنید." width="100%">
</picture>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><img src="https://img.shields.io/github/v/release/BlackkCore/Revifox?style=flat-square&label=release&color=00607a" alt="آخرین نسخه"></a>&nbsp;
<a href="https://github.com/BlackkCore/Revifox/releases"><img src="https://img.shields.io/github/downloads/BlackkCore/Revifox/total?style=flat-square&color=00607a" alt="تعداد دانلودها"></a>&nbsp;
<img src="https://img.shields.io/badge/Windows%2011-x64-00607a?style=flat-square" alt="ویندوز ۱۱ (x64)">&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-5fd0f0?style=flat-square" alt="مجوز GPL-3.0-only"></a>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-installer-fa-dark.png"><img src="assets/readme/cta-installer-fa-light.png" alt="دانلود برای ویندوز ۱۱" height="56"></picture></a>
</p>

<p dir="rtl"><sub><a href="https://github.com/BlackkCore/Revifox/releases/latest">دانلود آخرین نسخه: فایل پرتابل ZIP، هش‌ها و امضاها</a> · <a href="https://github.com/BlackkCore/Revifox/releases">همهٔ نسخه‌ها</a> · <a href="docs/USAGE.md">راهنمای استفاده (انگلیسی)</a> · <a href="https://revifox.cv/">وب‌سایت Revifox</a></sub></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/stage-fa-dark.png">
  <img src="assets/readme/stage-fa-light.png" alt="صفحهٔ Scan &amp; Boost و Tweaks در نسخهٔ پرتابل Revifox v1.0.0." width="100%">
</picture>
</p>

<p dir="rtl"><sub>گرفته‌شده از نسخهٔ پرتابل Revifox v1.0.0 در محیط Windows 11 Sandbox.</sub></p>

</div>

<div dir="rtl">

> [!NOTE]
> **بدون گواهی امضای عمومی ویندوز.** ویندوز ناشر را **ناشناس (Unknown Publisher)** نشان می‌دهد و ممکن است SmartScreen هشدار دهد. نسخهٔ v1.0.1 به‌صورت فایل پرتابل (`Revifox-1.0.1-win-x64.zip`) همراه با امضای GPG (`.sig`)، امضای ECDSA P-256 (`.sig256`) و `SHA256SUMS.txt` منتشر می‌شود. این امضاها اصالت فایل را تأیید می‌کنند و هشدار SmartScreen را حذف نمی‌کنند. بخش [بررسی فایل‌ها](#verify) را ببینید.

<a id="features"></a>

## قابلیت‌ها

Revifox v1.0.1 یک بهینه‌ساز پرتابل برای ویندوز ۱۱ است. هر زمان بخواهید سیستم را بررسی می‌کند، نشان می‌دهد چه تغییراتی پیشنهاد می‌شود و تا خودتان موارد را انتخاب و روی Apply کلیک نکنید، چیزی تغییر نمی‌دهد.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/features-fa-dark.png">
  <img src="assets/readme/features-fa-light.png" alt="شش قابلیت: اندازه‌گیری به‌جای حدس، نتایج بررسی، بررسی پیش از اعمال، تاریخچه و بازگردانی، پشتیبانی از فارسی و انگلیسی" width="100%">
</picture>

<details>
<summary><strong>همهٔ قابلیت‌ها</strong></summary>
<br>

- بخش Scan &amp; Boost فقط وقتی روی **Scan My PC** کلیک کنید اجرا می‌شود. فایل‌های موقت، Prefetch، کش شیدر DirectX، گزارش‌های خطای ویندوز، برنامه‌های استارتاپ، سرویس‌های غیرضروری، وظایف زمان‌بندی‌شده و تنظیمات بازی را بررسی و هر مورد را با `Action Needed`، `Recommended`، `Optional`، `Maintenance`، `Healthy` یا `Info` برچسب‌گذاری می‌کند.
- بخش Tweaks شامل ۶۹ بهینه‌سازی سازگار با WinUtil با تشخیص زندهٔ وضعیت، توضیحات ساده، وضعیت بازگردانی، جست‌وجو و پیش‌تنظیم‌های انتخابی (`Standard (Recommended)`، `Minimal`، `Advanced`، `Select Installed Tweaks`، `Clear`) است. پیش‌تنظیم‌ها فقط تیک موارد را تغییر می‌دهند و به‌صورت خودکار اجرا نمی‌شوند.
- بخش Apps مدیریت برنامه‌های WinGet (جست‌وجو، فیلتر دسته‌بندی، نمایش فقط نصب‌شده‌ها، نصب، حذف و ارتقای گروهی) و حذف برنامه‌های پیش‌فرض ویندوز (AppX Removal) را برای ۳۴ برنامه در ۶ دسته در کنار هم دارد. اجزای حیاتی ویندوز محافظت می‌شوند و پیش از نصب مجدد، در دسترس بودن بسته در WinGet بررسی می‌شود.
- بخش Config &amp; Updates وضعیت فعلی Windows Update را بدون تغییر می‌خواند و امکان انتخاب یکی از سه پروفایل `Windows Default`، `Recommended (Stable)` و `Disable Updates (NOT RECOMMENDED)` را می‌دهد. ویژگی‌های اختیاری ویندوز (`.NET 3.5`، `WSL`، `Hyper-V`، `Windows Sandbox`، `DirectPlay`)، نقاط بازیابی و تعمیرات ویندوز (`DISM`، `SFC`، ریست شبکه، تعمیر Windows Update و WinGet) نیز در این بخش قرار دارند.
- بخش Undo &amp; Proof تاریخچهٔ تغییرات را در پایگاه دادهٔ `%ProgramData%\Revifox\` حتی پس از ریستارت نگه می‌دارد. می‌توانید یک تغییر یا همهٔ تغییرات Revifox را برگردانید، با بازگردانی مقدار قبلی و تشخیص تغییراتی که بیرون از Revifox انجام داده‌اید.
- بخش عیب‌یابی سیستم به‌طور پیش‌فرض بسته است و مصرف CPU و RAM، دمای سنسورها در صورت پشتیبانی ویندوز، فضای دیسک، سلامت SSD، زمان بوت، پاور پلن و پردازش‌های پرمصرف را نشان می‌دهد. مقایسهٔ قبل و بعد ویندوز پس از ریستارت حفظ می‌شود و ثبت فریم‌تایم بازی (`DXGI/ETW`) نیز در دسترس است.
- پشتیبانی کامل از فارسی (راست‌به‌چپ) و انگلیسی، پوستهٔ تیره، روشن و هماهنگ با ویندوز، بدون تله‌متری.

</details>

<a id="get-started"></a>

## دانلود و شروع کار

به ویندوز ۱۱ (build 22000 یا بالاتر) روی پردازندهٔ ۶۴ بیتی Intel یا AMD، درایو سیستم NTFS و حساب مدیر نیاز دارید. ARM64، ویندوز ۱۰ و Windows Server پشتیبانی نمی‌شوند.

1. فایل `Revifox-1.0.1-win-x64.zip` و فایل‌های امضا را از [آخرین نسخه](https://github.com/BlackkCore/Revifox/releases/latest) دانلود کنید.
2. هش `SHA256SUMS.txt` و امضاهای GPG را بررسی کنید (بخش [بررسی فایل‌های دانلودشده](#verify)).
3. فایل ZIP را در پوشه‌ای قابل‌نوشتن استخراج کرده و `Revifox.App.exe` را اجرا کنید.
4. درخواست دسترسی مدیر (UAC) را تأیید کنید. تا وقتی موارد را انتخاب نکنید و روی **Apply** نزنید، چیزی تغییر نمی‌کند.

> [!IMPORTANT]
> برای جزئیات مسیرهای ذخیره‌سازی (`%LocalAppData%\Revifox\settings.json` و `%ProgramData%\Revifox\`)، به‌روزرسانی‌های پرتابل و حذف تمیز برنامه، [راهنمای استفاده (انگلیسی)](docs/USAGE.md) را ببینید.

<a id="screenshots"></a>

## تصاویر

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/showcase-fa-dark.png">
  <img src="assets/readme/showcase-fa-light.png" alt="صفحات Tweaks و Config &amp; Updates در Revifox." width="100%">
</picture>

<details>
<summary><strong>تصاویر کامل:</strong> Scan &amp; Boost، مقایسهٔ قبل و بعد، Tweaks، برنامه‌ها (WinGet و AppX)، پیکربندی و به‌روزرسانی‌ها، بازگردانی و تنظیمات</summary>
<br>

<img src="assets/screenshots/scan-boost.png" alt="صفحهٔ Scan &amp; Boost با نتایج واقعی اسکن" width="100%">

<img src="assets/screenshots/before-after.png" alt="مقایسهٔ قبل و بعد و پنل تاشوی عیب‌یابی سیستم" width="100%">

<img src="assets/screenshots/tweaks.png" alt="صفحهٔ Tweaks با ۶۹ بهینه‌سازی و پیش‌تنظیم‌های انتخابی" width="100%">

<img src="assets/screenshots/apps-winget.png" alt="صفحهٔ برنامه‌ها (کاتالوگ WinGet)" width="100%">

<img src="assets/screenshots/apps-appx.png" alt="صفحهٔ حذف برنامه‌های پیش‌فرض (AppX Removal)" width="100%">

<img src="assets/screenshots/config-updates.png" alt="صفحهٔ پیکربندی و پروفایل‌های Windows Update" width="100%">

<img src="assets/screenshots/undo-proof.png" alt="صفحهٔ بازگردانی و تاریخچهٔ تغییرات" width="100%">

<img src="assets/screenshots/settings.png" alt="صفحهٔ تنظیمات شامل زبان، پوسته، به‌روزرسانی پرتابل و دربارهٔ برنامه" width="100%">

</details>

<a id="safety"></a>

## ایمنی

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/flow-fa-dark.png">
  <img src="assets/readme/flow-fa-light.png" alt="اسکن، نتایج بررسی، پیش‌نمایش، تأیید کاربر، سپس اعمال و بازگردانی تغییرات" width="100%">
</picture>

تغییرات قابل‌بازگردانی مقدار قبلی خود را در `%ProgramData%\Revifox\` ذخیره می‌کنند تا حتی پس از راه‌اندازی مجدد قابل بازگردانی باشند. تغییری فقط زمانی اعمال می‌شود که:

1. خودتان موارد را انتخاب کرده و روی **Apply** کلیک کنید. هنگام شروع برنامه هیچ اسکنی اجرا نمی‌شود و پیش‌تنظیم‌های Tweaks فقط تیک‌ها را تغییر می‌دهند.
2. برای موارد قابل‌بازگردانی، مقدار فعلی سیستم پیش از تغییر خوانده و ذخیره شده باشد. کارهای غیرقابل‌بازگردانی (پاک‌سازی فضا، حذف بسته‌ها و تعمیرات ویندوز) از پیش مشخص شده‌اند.
3. هنگام بازگردانی، Revifox تغییراتی را که بیرون از برنامه داده‌اید تشخیص می‌دهد و دست به آن‌ها نمی‌زند.
4. بسته‌های حیاتی AppX ویندوز در برابر حذف محافظت می‌شوند. Revifox به‌طور خودکار Defender، SmartScreen، فایروال، UAC، VBS/HVCI یا BitLocker را خاموش نمی‌کند.

به‌روزرسانی‌های پرتابل درون‌برنامه‌ای پیش از استخراج، `SHA256SUMS.txt` و امضای ECDSA P-256 (`.sig256`) را با کلید عمومی ثبت‌شده در برنامه بررسی می‌کنند و در صورت نبود یا خطای امضا متوقف می‌شوند.

## انتشار پرتابل

| | نسخهٔ پرتابل Revifox v1.0.1 (`Revifox-1.0.1-win-x64.zip`) |
|---|---|
| بستهٔ انتشار | فقط فایل پرتابل ZIP (بدون فایل نصبی EXE) |
| امکانات | دسترسی کامل به هر پنج بخش پس از تأیید UAC |
| تنظیمات | `%LocalAppData%\Revifox\settings.json` |
| تاریخچهٔ بازگردانی و مبناها | `%ProgramData%\Revifox\` (حفظ‌شده پس از ریستارت و به‌روزرسانی) |
| وظیفهٔ پایش پس‌زمینه | ندارد |
| حذف برنامه | بازگردانی تغییرات ناخواسته در **Undo &amp; Proof** و حذف پوشهٔ برنامه |

## آنچه باید بدانید

- ۶۹ بهینه‌سازی سازگار با WinUtil و ۳۴ بستهٔ AppX در ۶ دسته درون برنامه قرار دارند.
- پاک‌سازی فضا (Windows Temp، User Temp، Prefetch، کش شیدر DirectX و گزارش‌های خطا) فایل‌های قفل‌شده یا محافظت‌شده را رد می‌کند و فضای دیسک را آزاد می‌کند؛ باعث افزایش FPS نمی‌شود. پاک کردن کش شیدر DirectX باعث بازسازی شیدرها در اجرای بعدی بازی‌ها و احتمال لگ کوتاه می‌شود.
- سیاست‌های تعویق در پروفایل **Recommended (Stable)** روی ویندوز ۱۱ Pro، Enterprise و Education اعمال می‌شوند؛ ویرایش Home این سیاست‌ها را نادیده می‌گیرد.
- دمای CPU و GPU فقط وقتی نمایش داده می‌شود که WMI، ACPI یا درایور آن را ارائه دهد. نبود سنسور با `Unavailable` نمایش داده می‌شود و عددی حدس زده نمی‌شود.
- ثبت فریم‌تایم بازی (`DXGI/ETW`) پیاده‌سازی و با آزمون خودکار بررسی شده، اما اجرای زندهٔ آن در بازی‌های DirectX روی کارت گرافیک فیزیکی هنوز در درایورهای مختلف آزمایش نشده است.

## نسخه‌های آزمایش‌شدهٔ ویندوز

برای نسخهٔ 1.0.1.

| محیط | موارد آزمایش‌شده |
|---|---|
| Windows 11 x64 (Windows Sandbox) | استخراج و اجرای نسخهٔ پرتابل، هر شش صفحه به فارسی (RTL) و انگلیسی، Scan &amp; Boost دستی، Apply، Undo All و بازگردانی تغییرات ثبت‌شده با v1.0.0 |
| مجموعه آزمون‌های خودکار (۵ پروژه) | ۵۴۷ آزمون موفق شامل منطق اصلی، بهینه‌سازی‌ها، بررسی AppX، مدیریت WinGet، پروفایل‌های Windows Update، بازگردانی و تشخیص تداخل، پایگاه دادهٔ SQLite، دسترسی پوشه‌ها و بررسی امضای ECDSA P-256 / SHA-256 |

نسخهٔ ARM64 وجود ندارد و ویندوز ۱۰ و Windows Server پشتیبانی نمی‌شوند.

<a id="faq"></a>

## سؤالات متداول

<details>
<summary><strong>آیا بدون اجازه چیزی را تغییر می‌دهد؟</strong></summary>
<br>

خیر. باز کردن Revifox هیچ اسکنی اجرا نمی‌کند و هیچ تنظیمی را تغییر نمی‌دهد. پیش‌تنظیم‌های Tweaks فقط تیک‌ها را می‌زنند و تا کلیک روی **Apply** کاری انجام نمی‌شود.

</details>

<details>
<summary><strong>آیا اطلاعاتی از سیستم به خارج ارسال می‌شود؟</strong></summary>
<br>

Revifox تله‌متری ندارد. اگر بررسی خودکار به‌روزرسانی روشن باشد، آخرین نسخه را از GitHub (`api.github.com`) می‌پرسد که مانند هر درخواست وب، نشانی IP و نسخهٔ Revifox را به GitHub نشان می‌دهد. می‌توانید آن را در **Settings &gt; Updates** خاموش کنید. دانلود به‌روزرسانی فقط با درخواست شما انجام و پیش از استخراج با `SHA256SUMS.txt` و `.sig256` بررسی می‌شود. بخش **Apps (WinGet)** ابزار `winget` خود ویندوز را اجرا می‌کند.

</details>

<details>
<summary><strong>چرا ویندوز دربارهٔ فایل دانلودشده هشدار می‌دهد؟</strong></summary>
<br>

Revifox گواهی تجاری Authenticode ندارد، بنابراین ویندوز **Unknown Publisher** نشان می‌دهد و SmartScreen ممکن است هشدار دهد یا **Smart App Control** در صورت روشن بودن آن را مسدود کند. امضاهای انتشار اصالت فایل را تأیید می‌کنند و هشدار SmartScreen را برطرف نمی‌کنند. محافظت‌های امنیتی ویندوز را برای اجرای Revifox خاموش نکنید.

</details>

<a id="verify"></a>

## بررسی فایل‌های دانلودشده

هش `SHA256SUMS.txt` و هر دو امضای GPG (`.sig`) را با `Revifox-public-key.asc` همان نسخه بررسی کنید:

<div dir="ltr">

```powershell
Get-FileHash .\Revifox-1.0.1-win-x64.zip -Algorithm SHA256
gpg --import Revifox-public-key.asc
gpg --verify SHA256SUMS.txt.sig SHA256SUMS.txt
gpg --verify Revifox-1.0.1-win-x64.zip.sig Revifox-1.0.1-win-x64.zip
```

</div>

اثر انگشت رسمی کلید امضای GPG برابر است با:

<div dir="ltr">

```text
0B96062F669784D5B20D12966F36F847279C207D
```

</div>

جزئیات بررسی `.sig256` (ECDSA P-256) در [docs/RELEASE-AND-VERIFY.md](docs/RELEASE-AND-VERIFY.md) آمده است.

<a id="build"></a>

## ساخت از کد منبع

پیش‌نیازها:

- ویندوز <span dir="ltr">11 x64</span>.
- <span dir="ltr">[.NET SDK](https://dotnet.microsoft.com/download/dotnet/10.0)</span> نسخهٔ 10.0.404 (در فایل `global.json`).
- ابزار PowerShell 7 (`pwsh`).
- دسترسی به اینترنت و nuget.org برای بازیابی اولیهٔ وابستگی‌ها.

برای ساخت برنامه از آرشیو کد منبع، نیازی به Git نیست. دستورهای زیر را از پوشه‌ای اجرا کنید که فایل `Revifox.sln` در آن قرار دارد:

<div dir="ltr">

```powershell
dotnet restore Revifox.sln --locked-mode
```

```powershell
dotnet build Revifox.sln -c Release --no-restore -warnaserror
```

```powershell
dotnet test Revifox.sln -c Release --no-build --filter "Category!=DevPc"
```

</div>

فیلتر بالا را حذف نکنید؛ آزمون‌های `DevPc` اطلاعات سیستم میزبان را می‌خوانند.

<div dir="ltr">

```powershell
pwsh -NoProfile -File .\tools\packaging\build-portable.ps1 -ProductVersion 1.0.1
```

</div>

دستور آخر فایل `Revifox-1.0.1-win-x64.zip` و `SHA256SUMS.txt` را در `artifacts\release-v1.0.1` می‌سازد.

## انجمن کاربران

Revifox آزاد و متن‌باز است. برای همراهی با توسعه یا دریافت کمک، به انجمن BlackCore بپیوندید.

- وب‌سایت BlackCore: <span dir="ltr">[https://blackcore.cv/](https://blackcore.cv/)</span>
- تلگرام: https://t.me/B1ackCore
- وب‌سایت Revifox: https://revifox.cv/

## مجوز و سازندگان

<p dir="ltr">© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.</p>

کد اصلی Revifox نرم‌افزاری آزاد است که منحصراً تحت نسخهٔ ۳ مجوز عمومی همگانی گنو (SPDX: `GPL-3.0-only`)، بدون هیچ‌گونه ضمانتی، منتشر می‌شود. برای جزئیات، [متن مجوز](LICENSE) را مطالعه کنید. اجزای متعلق به اشخاص ثالث، مجوزهای خود را دارند: [اطلاعیه‌های مربوط به اجزای شخص ثالث](THIRD-PARTY-NOTICES.txt). از ایجاد فورک و ارسال Pull Request استقبال می‌کنیم: [راهنمای مشارکت](CONTRIBUTING.md).

[مجوز تکمیلی](LICENSE-EXCEPTION.txt) امکان توزیع Revifox به همراه [فایل‌های Microsoft](https://github.com/dotnet/core/blob/main/license-information-windows.md) موجود در آن را فراهم می‌کند. <span dir="ltr">BlackCore</span> نامی است که <span dir="ltr">Zekky</span> از آن استفاده می‌کند. تمامی حقوق لوگو و نماد روباه محفوظ است و نسخه‌های تغییریافته باید نام و نشان خود را داشته باشند.

مستندات انگلیسی: [راهنمای استفاده](docs/USAGE.md) · [بررسی امضا و انتشار](docs/RELEASE-AND-VERIFY.md) · [امنیت](SECURITY.md) · [تغییرات](CHANGELOG.md)

</div>

<div align="center">

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/footer-fa-dark.png">
    <img src="assets/readme/footer-fa-light.png" alt="ابتدا وضعیت سیستم را بررسی کنید، سپس دربارهٔ اعمال تغییرات تصمیم بگیرید. دانلود آخرین نسخه" width="100%">
  </picture>
</a>
</p>

<p dir="rtl"><a href="#get-started">دانلود</a> · <a href="README.md">English</a></p>

</div>
