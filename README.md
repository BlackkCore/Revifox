<div align="center">

<p><strong>English</strong> · <a href="README.fa.md"><strong>فارسی</strong></a> &nbsp;|&nbsp; <a href="#get-started"><strong>Download</strong></a> · <a href="#features"><strong>Features</strong></a> · <a href="#screenshots"><strong>Screenshots</strong></a> · <a href="#safety"><strong>Safety</strong></a> · <a href="#faq"><strong>FAQ</strong></a> · <a href="#verify"><strong>Verify</strong></a> · <a href="#build"><strong>Build</strong></a></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-en-dark.svg">
  <img src="assets/readme/hero-en-light.svg" alt="Revifox: Optimize with proof. See what slows your PC down, see what would change, and approve it first." width="100%">
</picture>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><img src="https://img.shields.io/github/v/release/BlackkCore/Revifox?style=flat-square&label=release&color=00607a" alt="Latest release"></a>&nbsp;
<a href="https://github.com/BlackkCore/Revifox/releases"><img src="https://img.shields.io/github/downloads/BlackkCore/Revifox/total?style=flat-square&color=00607a" alt="Total downloads"></a>&nbsp;
<img src="https://img.shields.io/badge/Windows%2011-x64-00607a?style=flat-square" alt="Windows 11 x64">&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-5fd0f0?style=flat-square" alt="License GPL-3.0-only"></a>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-installer-en-dark.png"><img src="assets/readme/cta-installer-en-light.png" alt="Download for Windows 11" height="56"></picture></a>
</p>

<p><sub><a href="https://github.com/BlackkCore/Revifox/releases/latest">Download latest: Portable ZIP, checksums and signatures</a> · <a href="https://github.com/BlackkCore/Revifox/releases">All versions and releases</a> · <a href="docs/USAGE.md">Usage guide</a> · <a href="https://revifox.cv/">Revifox website</a></sub></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/stage-en-dark.png">
  <img src="assets/readme/stage-en-light.png" alt="Revifox v1.0.0 Portable showing Scan &amp; Boost and Tweaks." width="100%">
</picture>
</p>

<p><sub>Captured from Revifox v1.0.0 Portable running in Windows 11 Sandbox.</sub></p>

</div>

> [!NOTE]
> **No public code-signing certificate.** Windows shows **Unknown Publisher** and SmartScreen may warn you. Revifox v1.0.1 ships as a portable ZIP (`Revifox-1.0.1-win-x64.zip`) signed with GPG (`.sig`), ECDSA P-256 (`.sig256`) and `SHA256SUMS.txt`. Those signatures confirm the download matches the official release, and they do not remove SmartScreen warnings. See [Verify your download](#verify).

<a id="features"></a>

## Features

Revifox v1.0.1 is a portable Windows 11 optimizer. It inspects your PC when you ask it to, shows what it would change, and leaves everything untouched until you select items and click Apply.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/features-en-dark.png">
  <img src="assets/readme/features-en-light.png" alt="Six features: measured not guessed, findings, review first, history and undo, English and Persian" width="100%">
</picture>

<details>
<summary><strong>All features</strong></summary>
<br>

- Scan &amp; Boost runs only when you click **Scan My PC**. It checks temporary files, Prefetch, DirectX Shader Cache, Windows Error Reports, startup items, non-essential services, scheduled tasks and gaming settings, and labels each item as `Action Needed`, `Recommended`, `Optional`, `Maintenance`, `Healthy` or `Info`.
- Tweaks includes 69 WinUtil-compatible Windows tweaks with live state detection, plain descriptions, reversibility badges, search and selection-only presets (`Standard (Recommended)`, `Minimal`, `Advanced`, `Select Installed Tweaks`, `Clear`). Presets only tick checkboxes and never apply changes on their own.
- Apps combines a WinGet package manager (search, category filters, Installed Only, batch install, uninstall and Upgrade All) with Built-in Apps (AppX Removal) for 34 preinstalled Windows 11 apps across 6 categories. Essential Windows components stay protected, and reinstalling checks live WinGet availability first before offering a Microsoft Store link or reporting `Reinstallation Unavailable`.
- Config &amp; Updates reads your current Windows Update state without changing it and lets you switch between `Windows Default`, `Recommended (Stable)` and `Disable Updates (NOT RECOMMENDED)`. It also manages Windows Optional Features (`.NET 3.5`, `WSL`, `Hyper-V`, `Windows Sandbox`, `DirectPlay`), System Restore Points and built-in repairs (`DISM`, `SFC`, Network Reset, Windows Update Repair, WinGet Repair).
- Undo &amp; Proof saves a persistent SQLite journal in `%ProgramData%\Revifox\` across restarts. You can undo a single action or revert all Revifox changes, with previous-value restoration and conflict detection that keeps edits you made outside Revifox.
- System Diagnostics sits collapsed by default inside Scan &amp; Boost and reports CPU and RAM load, sensor temperatures when Windows exposes them, disk capacity, SSD health, boot time, power plan and heavy processes. Long-term Windows Before &amp; After comparisons persist across restarts, alongside DXGI/ETW Gaming Performance capture.
- English and Persian (right to left) with Dark, Light and Follow Windows themes, and no telemetry.

</details>

<a id="get-started"></a>

## Get started

You need Windows 11 (build 22000 or newer) on a 64-bit Intel or AMD processor, an NTFS system drive and an administrator account. ARM64, Windows 10 and Windows Server are not supported.

1. Download `Revifox-1.0.1-win-x64.zip` and the signature files from the [latest release](https://github.com/BlackkCore/Revifox/releases/latest).
2. Check `SHA256SUMS.txt` and the GPG signatures (see [Verify your download](#verify)).
3. Extract the ZIP to any writable folder and run `Revifox.App.exe`.
4. Approve the Windows administrator prompt. Nothing changes until you select items and click **Apply**.

> [!IMPORTANT]
> See the [usage guide](docs/USAGE.md) for where settings and Undo history are stored (`%LocalAppData%\Revifox\settings.json` and `%ProgramData%\Revifox\`), how portable updates work and how to remove Revifox cleanly.

<a id="screenshots"></a>

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/showcase-en-dark.png">
  <img src="assets/readme/showcase-en-light.png" alt="Revifox Tweaks and Config &amp; Updates screens." width="100%">
</picture>

<details>
<summary><strong>Full screens:</strong> Scan &amp; Boost, Before &amp; After, Tweaks, Apps (WinGet &amp; AppX Removal), Config &amp; Updates, Undo &amp; Proof and Settings</summary>
<br>

<img src="assets/screenshots/scan-boost.png" alt="Scan &amp; Boost screen with real scan results" width="100%">

<img src="assets/screenshots/before-after.png" alt="Before &amp; After and collapsible System Diagnostics" width="100%">

<img src="assets/screenshots/tweaks.png" alt="Tweaks screen with selection-only presets and 69 tweaks" width="100%">

<img src="assets/screenshots/apps-winget.png" alt="Apps screen showing the WinGet catalog" width="100%">

<img src="assets/screenshots/apps-appx.png" alt="Apps screen showing Built-in Apps (AppX Removal)" width="100%">

<img src="assets/screenshots/config-updates.png" alt="Config &amp; Updates screen showing Windows Update profiles and optional features" width="100%">

<img src="assets/screenshots/undo-proof.png" alt="Undo &amp; Proof screen showing persistent change history" width="100%">

<img src="assets/screenshots/settings.png" alt="Settings screen showing language, theme, portable updates and About" width="100%">

</details>

<a id="safety"></a>

## Safety

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/flow-en-dark.png">
  <img src="assets/readme/flow-en-light.png" alt="Scan, findings, preview, your approval, then apply and undo" width="100%">
</picture>

Reversible changes save their previous values to `%ProgramData%\Revifox\` so you can undo them even after restarting Windows. A change runs only when:

1. You select the items yourself and click **Apply**. Startup never runs a scan or modifies Windows, and Tweak presets only change checkboxes.
2. For reversible settings, Revifox reads and stores the current value before modifying it. Non-reversible actions (storage cleanups, package removals and Windows repairs) are labelled up front.
3. During Undo, Revifox checks whether a setting changed outside Revifox after it was applied and leaves external edits alone.
4. Essential Windows AppX packages stay protected from removal. Revifox does not automatically disable Defender, SmartScreen, the firewall, UAC, VBS/HVCI or BitLocker.

In-app portable updates check both `SHA256SUMS.txt` and the `.sig256` ECDSA P-256 signature against the public key built into the app, and stop if either check fails or the signature is missing.

## Portable distribution

| | Revifox v1.0.1 Portable (`Revifox-1.0.1-win-x64.zip`) |
|---|---|
| Package | Portable ZIP only (no installer EXE) |
| Features | Full access to all five tabs after approving the UAC prompt |
| Settings | `%LocalAppData%\Revifox\settings.json` |
| Undo history &amp; baselines | `%ProgramData%\Revifox\` (kept across restarts and updates) |
| Background watcher task | None |
| Removal | Revert any changes you do not want in **Undo &amp; Proof**, then delete the folder |

## What to expect

- 69 WinUtil-compatible tweaks and 34 AppX entries across 6 categories are built into the app.
- Storage cleanup (Windows Temp, User Temp, Prefetch, DirectX Shader Cache and Windows Error Reports) skips locked or protected files and frees disk space; it does not increase FPS. Clearing DirectX Shader Cache makes games rebuild shaders on next launch, which can cause brief stuttering.
- Update deferral policies in **Recommended (Stable)** apply on Windows 11 Pro, Enterprise and Education; Windows 11 Home ignores deferral policies.
- CPU and GPU temperatures appear only when WMI, ACPI or your driver exposes them. Missing sensors show `Unavailable` instead of a guessed number.
- Gaming frame-time capture (`DXGI/ETW`) is built and unit-tested, though live capture during a real DirectX game on a physical GPU has not yet been tested across different GPU drivers.

## Tested Windows versions

For version 1.0.1.

| Environment | What was tested |
|---|---|
| Windows 11 x64 (Windows Sandbox) | Portable ZIP extraction, startup, all six screens in English and Persian (RTL), manual Scan &amp; Boost, Apply, Undo All, and undoing changes recorded by v1.0.0 |
| Automated test suite (5 projects) | 547 passing tests covering core logic, tweaks, AppX availability checks, WinGet handling, Windows Update profiles, Undo and conflict detection, SQLite persistence, folder permissions and ECDSA P-256 / SHA-256 update verification |

There is no ARM64 build. Windows 10 and Windows Server are not supported.

<a id="faq"></a>

## Frequently asked questions

<details>
<summary><strong>Does it change anything without asking?</strong></summary>
<br>

No. Opening Revifox does not scan or touch any setting. Tweak presets only check boxes, and nothing runs until you click **Apply**.

</details>

<details>
<summary><strong>Does Revifox send data anywhere?</strong></summary>
<br>

Revifox collects no telemetry. When automatic update checks are turned on, it requests the latest release from GitHub (`api.github.com`), which exposes your IP address and Revifox version to GitHub like any web request. You can disable that in **Settings &gt; Updates**. Updates download only when you start them and are checked against `SHA256SUMS.txt` and `.sig256` before extraction. Using **Apps (WinGet)** runs Windows's own `winget` tool.

</details>

<details>
<summary><strong>Windows SmartScreen or Smart App Control warns about the download.</strong></summary>
<br>

Revifox has no commercial Authenticode certificate, so Windows displays **Unknown Publisher** and SmartScreen may warn you. **Smart App Control**, if enabled, may block it. Release signatures confirm the archive is genuine, and they do not satisfy Windows SmartScreen. Do not turn off Windows security protections to run Revifox.

</details>

<a id="verify"></a>

## Verify your download

Check `SHA256SUMS.txt` and both detached GPG signatures (`.sig`) using `Revifox-public-key.asc` from the same release:

```powershell
Get-FileHash .\Revifox-1.0.1-win-x64.zip -Algorithm SHA256
gpg --import Revifox-public-key.asc
gpg --verify SHA256SUMS.txt.sig SHA256SUMS.txt
gpg --verify Revifox-1.0.1-win-x64.zip.sig Revifox-1.0.1-win-x64.zip
```

The official GPG signing key fingerprint is:

```text
0B96062F669784D5B20D12966F36F847279C207D
```

See [docs/RELEASE-AND-VERIFY.md](docs/RELEASE-AND-VERIFY.md) for `.sig256` ECDSA P-256 verification instructions.

<a id="build"></a>

## Build from source

You need:

- Windows 11 x64.
- [.NET SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 10.0.404 (see `global.json`).
- PowerShell 7 (`pwsh`).
- Internet access to nuget.org for the first restore.

Git is not needed for an exported source archive. Run these from the folder that holds `Revifox.sln`:

```powershell
dotnet restore Revifox.sln --locked-mode
```

```powershell
dotnet build Revifox.sln -c Release --no-restore -warnaserror
```

```powershell
dotnet test Revifox.sln -c Release --no-build --filter "Category!=DevPc"
```

Keep that filter: the `DevPc` tests read the PC they run on.

```powershell
pwsh -NoProfile -File .\tools\packaging\build-portable.ps1 -ProductVersion 1.0.1
```

That last command writes `Revifox-1.0.1-win-x64.zip` and `SHA256SUMS.txt` to `artifacts\release-v1.0.1`.

## Community

Revifox is free and open source. Join the BlackCore community to follow development or get help.

- BlackCore website: https://blackcore.cv/
- Telegram: https://t.me/B1ackCore
- Revifox website: https://revifox.cv/

## License and credits

© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.

Revifox's original code is free software under the GNU General Public License, version 3 only (SPDX: `GPL-3.0-only`), distributed without any warranty. See [LICENSE](LICENSE). Third-party components keep their own licenses: [third-party notices](THIRD-PARTY-NOTICES.txt). Forks and pull requests are welcome: [contributing](CONTRIBUTING.md).

An [additional permission](LICENSE-EXCEPTION.txt) allows sharing Revifox together with the [Microsoft files](https://github.com/dotnet/core/blob/main/license-information-windows.md) it ships. BlackCore is the name used by Zekky. The logo and fox mark are all rights reserved; modified versions need their own branding and must not imply endorsement by BlackCore.

[Usage guide](docs/USAGE.md) · [Verification &amp; Release](docs/RELEASE-AND-VERIFY.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<div align="center">

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/footer-en-dark.png">
    <img src="assets/readme/footer-en-light.png" alt="Your PC, explained before it is changed. Download latest" width="100%">
  </picture>
</a>
</p>

<p><a href="#get-started">Download</a> · <a href="README.fa.md">فارسی</a></p>

</div>
