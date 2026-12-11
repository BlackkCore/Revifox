<div align="center">

<p><strong>English</strong> · <a href="README.fa.md"><strong>فارسی</strong></a> &nbsp;|&nbsp; <a href="#get-started"><strong>Download</strong></a> · <a href="#features"><strong>Features</strong></a> · <a href="#screenshots"><strong>Screenshots</strong></a> · <a href="#safety"><strong>Safety</strong></a> · <a href="#faq"><strong>FAQ</strong></a> · <a href="#build"><strong>Build</strong></a></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-en-dark.svg">
  <img src="assets/readme/hero-en-light.svg" alt="Revifox: Optimize with proof. See what slows your PC down, see what would change, and approve it first." width="100%">
</picture>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><img src="https://img.shields.io/github/v/release/BlackkCore/Revifox?style=flat-square&label=release&color=00607a" alt="Latest release"></a>&nbsp;
<img src="https://img.shields.io/badge/Windows%2011-x64-00607a?style=flat-square" alt="Windows 11 x64">&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-5fd0f0?style=flat-square" alt="License GPL-3.0-only"></a>
</p>

<p>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-installer-en-dark.png"><img src="assets/readme/cta-installer-en-light.png" alt="Download for Windows 11" height="56"></picture></a>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-portable-en-dark.png"><img src="assets/readme/cta-portable-en-light.png" alt="Portable ZIP: scan only" height="56"></picture></a>
</p>

<p><sub><a href="https://github.com/BlackkCore/Revifox/releases/latest">Download latest: all files and checksums</a> · <a href="https://github.com/BlackkCore/Revifox/releases">All versions and pre-releases</a> · <a href="docs/INSTALL.md">Install guide</a> · <a href="https://revifox.pages.dev/">Revifox website</a></sub></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/stage-en-dark.png">
  <img src="assets/readme/stage-en-light.png" alt="The Revifox Diagnostics overview with startup time, storage and memory pressure, beside the Home screen. Sample data." width="100%">
</picture>
</p>

<p><sub>The screenshots show sample data.</sub></p>

</div>

> [!NOTE]
> **No public code-signing certificate.** Windows shows **Unknown Publisher**. The installer checks every file against Revifox's own signatures; see the [install guide](docs/INSTALL.md). Coming from 1.0.x? 1.1.0 needs a [clean installation](docs/MIGRATION.md).

<a id="features"></a>

## Features

Revifox is a Windows 11 optimizer. It shows what is slowing your PC down and what it would change, and it changes nothing until you have turned changes on, previewed them and approved them.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/features-en-dark.png">
  <img src="assets/readme/features-en-light.png" alt="Six features: measured not guessed, findings, timeline, review first, history and undo, English and Persian" width="100%">
</picture>

<details>
<summary><strong>All features</strong></summary>
<br>

- The Overview shows what Revifox could measure on your PC: startup time, storage, memory pressure and background load. If it could not measure something, it says so.
- A finding suggests a change only if that change would move a number Revifox measured.
- The Timeline lines up restarts, installs and updates so you can see when startup got slower. A likely cause is marked "suspected, not proven".
- Live check watches the PC for 10 seconds and changes nothing.
- The startup list shows the programs that start with Windows.
- In the Library you can search and filter the fixes, and see what each one would change and whether you can undo it.
- Pick a Conservative, Balanced or Aggressive level, or a quick setup for gaming, laptop battery or work. Either one only lists fixes, and you still choose and approve them.
- The Apps screen lists installed and Store apps, searches the official WinGet source and shows which apps have updates. It never installs, updates or removes anything.
- On a PC with two graphics chips you can choose which one a game uses. Revifox does not detect running games, and frame capture is turned off in this release.
- Hardware shows your PC's parts with driver advice. Benchmarks are short local tests that run only when you start them.
- History records what Revifox changed, even through a crash. You can undo one change, or revert everything after previewing and confirming it.
- Results compare measurements from before and after a fix, and are marked when several fixes changed together or a result is still pending. The report about your PC leaves out personal details.
- There are Simple and Advanced views in English and Persian, and no telemetry.

</details>

<a id="get-started"></a>

## Get started

You need Windows 11 (build 22000 or newer) on a 64-bit Intel or AMD processor, an NTFS system drive and an administrator account. There is no ARM64 build, and Windows 10 and Windows Server are not supported.

To install:

1. From the [latest release](https://github.com/BlackkCore/Revifox/releases/latest), download `Revifox-Setup-x64.exe`.
2. Double-click it, approve the administrator prompt and choose **Install**. It needs an internet connection.
3. Open **Revifox** from the Start menu. Scanning changes nothing. If you want Revifox to apply fixes, turn on **Settings > Allow Revifox to make changes**.

To only look at your PC, download the `portable-diagnosis-only` ZIP, extract it and run `Revifox.App.exe`.

GitHub shows a SHA-256 beside every release file, and `SHA256SUMS.txt` lists the same values. Download only from that page, because there is no second, independent place to compare against.

<a id="screenshots"></a>

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/showcase-en-dark.png">
  <img src="assets/readme/showcase-en-light.png" alt="The Library screen, where each change says if it can be undone, and the Timeline screen, showing when startup got slower. Sample data." width="100%">
</picture>

<details>
<summary><strong>Full screens:</strong> Overview, Home, Library and Timeline</summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/overview-en-dark.png">
  <img src="assets/screenshots/overview-en-light.png" alt="Diagnostics overview with sample data" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/home-en-dark.png">
  <img src="assets/screenshots/home-en-light.png" alt="Home screen with sample data" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/library-en-dark.png">
  <img src="assets/screenshots/library-en-light.png" alt="Library screen with sample data" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/timeline-en-dark.png">
  <img src="assets/screenshots/timeline-en-light.png" alt="Timeline screen with sample data" width="100%">
</picture>

</details>

<a id="safety"></a>

## Safety

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/flow-en-dark.png">
  <img src="assets/readme/flow-en-light.png" alt="Scan, findings, preview, your approval, then apply and undo" width="100%">
</picture>

Revifox records every change it makes so you can undo it, and this release applies nothing that cannot be undone. A fix runs only when all of these are true. They are checked at preview and again when you apply:

1. You turned on **Allow Revifox to make changes** in Settings (off by default; a UAC prompt writes an admin-only flag; nothing in the app can turn it on by itself).
2. The engine holds a **signed fix list** accepted against the pinned root key and recently confirmed. An unsigned, unverifiable or stale list stays preview-only; undo still works.
3. The PC is **not managed** by an organization and the setting is not controlled by policy.
4. The fix **can be fully undone**, and your PC's current value can be read and saved first. If it cannot, nothing is changed.
5. You approved exactly those changes on a **protected confirmation screen**.
6. If the fix was **not tested on your Windows version or edition**, or Microsoft no longer supports your Windows, you also ticked a box accepting that warning.

Removing packages, cleanups and startup-app fixes also need a test record for your exact Windows version and edition. There are none yet, so you can only preview them. Hardware-accelerated GPU scheduling is also preview only until Revifox can check that your graphics card and driver support it. Revifox does not touch Defender, Windows Update, SmartScreen, the firewall, UAC, VBS/HVCI or BitLocker.

## Two ways to run it

| | Installed | Portable ZIP |
|---|---|---|
| Scan and diagnose, overview, timeline | yes | yes |
| Preview, apply and undo | yes, when the [safety conditions](#safety) are met | only beside an installed Revifox of the same version |
| Shortcuts | Start menu, desktop if you choose | none |

The [install guide](docs/INSTALL.md) covers uninstalling and repair.

The ZIP contains no privileged component. On its own it changes nothing.

## What works today

- The catalog has 56 entries, and the Library marks each one **Available on this PC** or **Preview only on this PC**.
- On an unmanaged PC, 22 settings can be applied, plus a graphics preference for a game you pick (two entries, checked by automated tests only). The rest are preview only.
- 16 of those 22 were tested on real Windows 11 24H2 Enterprise. On any other version or edition, including Home and Pro, Revifox says **Not tested on your Windows version or edition** and waits for you to accept that.
- 1.1.0 was tested in Windows Sandbox (Windows 11 24H2 Enterprise, build 26100) with throwaway signing keys: install, repair, uninstall, the warning for an untested change and the message about a rejected fix list. Applying a change, the production-signed files and a download from GitHub were not tested there, and the Sandbox runs with UAC off, so the Windows prompts were not either. On a physical PC (Windows 11 26H2 Pro), only the first 1.1.0 download has been run: a bug stopped it from applying anything. That bug is fixed in the current files, which have not applied a change on that PC yet.
- Installing creates no background watcher task.
- Uninstall from Windows Settings. It is refused while a change is still unresolved; the [install guide](docs/INSTALL.md#uninstall) says what to do.
- Revifox is not on WinGet.

<a id="faq"></a>

## Frequently asked questions

<details>
<summary><strong>Does Revifox send data anywhere?</strong></summary>
<br>

Revifox does not collect or send usage data. When it starts, it asks GitHub (`api.github.com`) whether a newer release exists; like any web request, that shows GitHub your IP address and the Revifox version. Turn it off in **Settings > Updates**. An update is downloaded and installed only after you approve it, and is checked by the installed verifier against Revifox's own signatures first. **Check now** under Apps (WinGet) runs the Windows WinGet tool, which may connect to the internet.

</details>

<details>
<summary><strong>Windows SmartScreen or Smart App Control warns about the download.</strong></summary>
<br>

The files are not signed with a public certificate, so SmartScreen may warn you. Smart App Control may block them if it is on (not tested). Do not turn off a protection for Revifox. If Windows blocks it, do not install it.

</details>

<a id="build"></a>

## Build from source

You need:

- Windows 11 x64.
- [.NET SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 10.0.404 exactly (see `global.json`).
- Visual Studio 2022 or its Build Tools with the **Desktop development with C++** workload (component `Microsoft.VisualStudio.Component.VC.Tools.x86.x64` and a Windows SDK), for the Native AOT parts.
- PowerShell 7 (`pwsh`).
- Internet access to nuget.org for the first restore.

Git is not needed for an exported source archive. Run these from the folder that holds `Revifox.sln`:

```powershell
dotnet restore Revifox.sln --locked-mode
```

```powershell
dotnet build Revifox.sln -warnaserror
```

```powershell
dotnet test Revifox.sln --no-build --filter "Category!=DevPc"
```

Keep that filter: the `DevPc` tests read the PC they run on.

To build the installer files and ZIPs with throwaway keys, run this from a clean Git clone. It installs nothing, and what it builds trusts only those keys, so a fork has to put in its own.

```powershell
pwsh .\tools\validation\prepare-production-shaped-candidate.ps1 -OutputDirectory <new folder> -OfflineKeyDirectory <folder outside the clone>
```

## Community

Revifox is free and open source. If you want to help, join the BlackCore community.

- BlackCore website: https://blackkcore.pages.dev/
- Telegram: https://t.me/B1ackCore
- Revifox website: https://revifox.pages.dev/

## License and credits

© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.

Revifox's original code is free software under the GNU General Public License, version 3 only (SPDX: `GPL-3.0-only`), distributed without any warranty. See [LICENSE](LICENSE). Third-party components keep their own licenses: [third-party notices](THIRD-PARTY-NOTICES.txt). Forks and pull requests are welcome. A contribution is offered under `GPL-3.0-only` with the same additional permission, and there is nothing else to sign.

An [additional permission](LICENSE-EXCEPTION.txt) allows sharing Revifox together with the [Microsoft files](https://github.com/dotnet/core/blob/main/license-information-windows.md) it ships. BlackCore is the name used by Zekky. The logo and fox mark are not under the GPL: all rights are reserved. A changed version needs its own name, logo and icon, and must not claim that BlackCore published or endorses it.

[Installation](docs/INSTALL.md) · [Moving from 1.0.x](docs/MIGRATION.md) · [Security](SECURITY.md)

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
