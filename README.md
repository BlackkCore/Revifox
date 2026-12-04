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
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-installer-en-dark.png"><img src="assets/readme/cta-installer-en-light.png" alt="Download installer (MSI)" height="56"></picture></a>
<a href="https://github.com/BlackkCore/Revifox/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/cta-portable-en-dark.png"><img src="assets/readme/cta-portable-en-light.png" alt="Portable ZIP: scan only" height="56"></picture></a>
</p>

<p><sub><a href="https://github.com/BlackkCore/Revifox/releases/latest">Download latest: all files and checksums</a> · <a href="https://github.com/BlackkCore/Revifox/releases">All versions and pre-releases</a> · <a href="docs/INSTALL.md">Install guide</a> · <a href="https://revifox.pages.dev/">Revifox website</a></sub></p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/stage-en-dark.png">
  <img src="assets/readme/stage-en-light.png" alt="The Revifox Home screen with a health score of 78, startup time, storage and memory pressure, beside the Review screen. Sample data." width="100%">
</picture>
</p>

<p><sub>Screenshots use made-up sample data, as their label says.</sub></p>

</div>

> [!NOTE]
> **Privately signed preview.** Builds are signed with a **self-signed certificate**, not a publicly trusted one, until public signing is adopted ([installation](docs/INSTALL.md), [public signing readiness](docs/packaging/PUBLIC-SIGNING.md)). All packages now include `LICENSE`, `LICENSE-EXCEPTION.txt`, `THIRD-PARTY-NOTICES.txt`, and the accompanying Microsoft redistribution license texts under `licenses/`.

<a id="features"></a>

## Features

**A Windows 11 optimizer that shows its evidence.** Revifox tells you what is slowing your PC down, shows what it would change, and changes something only after you preview it, approve it and have opted in.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/features-en-dark.png">
  <img src="assets/readme/features-en-light.png" alt="Six features: health score, findings, timeline, review first, changes and undo, English and Persian" width="100%">
</picture>

<details>
<summary><strong>Every feature in words</strong></summary>
<br>

- **Health score** from what could be measured on this PC, with startup time, storage and memory pressure. What could not be measured is marked, never guessed.
- **Findings** that suggest a change only when it would move a measured number.
- **Timeline** of restarts, installs and updates, showing when startup got slower. A likely cause is labelled "suspected, not proven".
- **Live check:** a 10-second, read-only look at what the PC is doing right now.
- **Startup list** of the programs that start with Windows.
- **Review & Apply:** see exactly what would change and whether it can be undone, then decide.
- **Changes & Undo:** a crash-recoverable journal of what Revifox changed, with per-item Undo and **Revert everything** in Settings (with preview and confirmation).
- **Results & Report:** real journal-derived before-and-after measurements (with per-fix attribution and honest shared-batch/pending labels) once a fix is applied, plus a privacy-safe report of the PC as it is now.
- **Simple and Advanced** views, in **English and Persian** (right to left).
- **No telemetry.**

</details>

<a id="get-started"></a>

## Get started

1. Download the files from the [latest release](https://github.com/BlackkCore/Revifox/releases/latest) and check them against `SHA256SUMS.txt`.
2. To allow changes, trust the certificate once. In PowerShell **run as administrator**, in the download folder:

   ```powershell
   Import-Certificate -FilePath .\revifox-private-release.cer -CertStoreLocation Cert:\LocalMachine\Root
   ```

3. Run the downloaded installer, `Revifox-<version>-x64.msi`.
4. Open Revifox. It scans without changing anything. To let it apply fixes, turn on **Settings > Allow Revifox to make changes**.

> [!IMPORTANT]
> Read [installation and trust setup](docs/INSTALL.md) first: what trusting a self-signed certificate means, its expiry dates, and how to remove it again.

<a id="screenshots"></a>

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/showcase-en-dark.png">
  <img src="assets/readme/showcase-en-light.png" alt="The Review screen, where each change says if it can be undone, and the Timeline screen, showing when startup got slower. Sample data." width="100%">
</picture>

<details>
<summary><strong>Full screens:</strong> Home, Review and Timeline</summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/home-en-dark.png">
  <img src="assets/screenshots/home-en-light.png" alt="Home screen with sample data" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/review-en-dark.png">
  <img src="assets/screenshots/review-en-light.png" alt="Review and Apply screen with sample data" width="100%">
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

Reversible changes are journalled and can be undone; irreversible ones are never applied in this release. A fix runs on your PC only when **all** of these hold, and the engine re-checks each one at preview and again at apply:

1. You turned on **Allow Revifox to make changes** in Settings (off by default; a UAC prompt writes an admin-only flag; nothing in the app can turn it on by itself).
2. The engine holds a **signed fix list** accepted against the pinned offline root key. The installer carries the first one; an unsigned or unverifiable list stays preview-only.
3. The PC is **not managed** by an organization and the setting is not controlled by policy.
4. The fix **can be fully undone**, and your PC's current value can be read and saved first. If it cannot, nothing is changed.
5. You approved the **preview** of exactly those changes.
6. If the fix was **not tested on your Windows version or edition**, or Microsoft no longer supports your Windows, you also ticked a box accepting that warning.

Irreversible fixes (package removal, cleanups) and startup-app fixes need a test record for your exact Windows version and edition. None has one, so they stay preview-only. **Hardware-accelerated GPU scheduling** is preview-only for everyone, until Revifox can check that your graphics card and driver support it. Nothing touches Defender, Windows Update, SmartScreen, the firewall, UAC, VBS/HVCI or BitLocker.

## Two ways to run it

| | Installer (`-x64.msi`) | Portable ZIP (`-portable-win-x64.zip`) |
|---|---|---|
| Scan and diagnose, health score, timeline | yes | yes |
| Preview fixes (what would change, can it be undone) | signed and trusted build only, through the elevated engine (one UAC prompt) | no |
| Apply and Undo | signed and trusted build only, and only where [every gate](#safety) is open | never: the ZIP is a different build with no engine, no watcher and no change code |
| Background measurements (scheduled task) | yes | no |
| Shortcuts (for everyone on the PC) | Start menu (default on), Desktop (default off) | none |

The ZIP never contains `Revifox.Engine.Host.exe`, the engine assemblies, the watcher or its task, so extracting it anywhere (including Program Files) cannot make changes.

## What to expect

- The Review screen labels each of the 53 listed fixes (plus 1 discovered-startup template = 54 catalog entries) **Available on this PC** or **Preview only on this PC**. The label is read-only; the engine still decides.
- On an unmanaged Windows 11 x64 PC, 22 of them can be applied (4 obsolete Google Update entries and 3 obsolete debloat entries were removed in 1.0.1). The rest are preview-only.
- **16 of those 22 have a real-Windows test record, on Windows 11 24H2 Enterprise**. Everywhere else, including Home and Pro, Revifox says **Not tested on your Windows version or edition** and waits for you to accept it. 6 of the 22 have no test record yet.

## Tested Windows versions

Recorded for version 1.0.1; later releases state their own evidence in their release notes.

| Windows 11 x64 | What was run |
|---|---|
| 24H2 Enterprise, build 26100 (Windows Sandbox) | Silent install, MSI Repair (watcher restore), battery watcher config, L2/L3 security checks, E5 signed catalog upgrade/downgrade/rogue rejection, H1 crash recovery, H2/M1 standard-user over-the-shoulder IPC & pipe-squatting rejection, real Apply, H3 `applied-changes.json` export, E6 Revert Everything, uninstall |
| 26H2 Pro, build 26300 (physical host) | Full solution unit/security/UI test suite and M8 performance measurements (UI startup, working set, idle CPU, watcher footprint); no OS mutations on host. Tested by hand: install with the setup wizard, one change applied and undone |

There is no native ARM64 package. Windows 10 and Windows Server are not supported. Test history for other versions: [compatibility](docs/rc1/COMPATIBILITY.md).

<a id="faq"></a>

## Frequently asked questions

<details>
<summary><strong>Does it change anything without asking?</strong></summary>
<br>

No. It scans without changing anything. A change needs your opt-in, a preview and your approval.

</details>

<details>
<summary><strong>Does Revifox send data anywhere?</strong></summary>
<br>

Revifox collects and sends no usage data. On startup it asks GitHub (`api.github.com`) whether a newer release exists; like any web request, that shows GitHub your IP address and the Revifox version. Turn it off in **Settings > Updates**. An update is downloaded and installed only after you approve it, and is checked against `SHA256SUMS.txt`, the pinned publisher signature and the installer's identity first. **Check now** under Apps (WinGet) runs the Windows WinGet tool, which may connect to the internet.

</details>

<details>
<summary><strong>Why can't I apply a fix?</strong></summary>
<br>

Apply needs every condition under [Safety](#safety). It stays off with the portable ZIP, with an untrusted certificate, with the opt-in off, on a PC managed by an organization, and for a fix that cannot be fully undone.

</details>

<details>
<summary><strong>Windows SmartScreen or Smart App Control warns about the download.</strong></summary>
<br>

The certificate is self-signed, so SmartScreen may warn. **Smart App Control**, when on, is expected to block this build (not tested). Changing that setting is your decision.

</details>

<details>
<summary><strong>How long does the signature last?</strong></summary>
<br>

The files carry an RFC 3161 timestamp, so Windows is expected to keep accepting their signatures after the certificate expires on **2029-12-02** (not tested). After **2028-12-02** a new installation cannot accept the shipped fix list.

</details>

<a id="verify"></a>

## Verify your download

Compare each file with `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\Revifox-*-x64.msi, .\revifox-private-release.cer -Algorithm SHA256
```

The certificate's SHA-256 must be:

```text
19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C
```

Each release's notes say what was and was not tested.

<a id="build"></a>

## Build from source

You need:

- Windows 11 x64.
- [.NET SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 10.0.404 or a newer 10.0 feature band (see `global.json`).
- Visual Studio 2022 or its Build Tools with the **Desktop development with C++** workload (component `Microsoft.VisualStudio.Component.VC.Tools.x86.x64` and a Windows SDK), for the Native AOT probes and watcher.
- PowerShell 7 (`pwsh`).
- Internet access to nuget.org for the first restore. WiX 5.0.2 is pinned in `.config/dotnet-tools.json` and restored by the packaging script.

Git is not needed for an exported source archive. Run these from the folder that holds `Revifox.sln`:

```powershell
dotnet restore Revifox.sln
```

```powershell
dotnet build Revifox.sln -warnaserror
```

```powershell
dotnet test Revifox.sln --no-build --filter "Category!=DevPc"
```

Keep that filter: the `DevPc` tests read the PC they run on.

```powershell
.\tools\packaging\build-release.ps1
```

The last command writes an **unsigned** installer, the scan-only ZIP, checksums and an SBOM to `artifacts\release\<version>` (it deletes that folder first, and in a Git checkout it needs a clean tree). It installs nothing.

<details>
<summary><strong>Limits of an unsigned build</strong></summary>
<br>

An unsigned build scans and diagnoses. It cannot Preview, Apply or Undo, and Windows shows "unknown publisher" for it. To build a version that can, use your own certificate and fix-list keys, never the ones pinned here (their private halves are not in this repository):

1. Make a certificate (`tools\packaging\new-private-signing-cert.ps1 -OutDir <folder outside any Git tree>`) or use one from your store.
2. Make fix-list keys and sign the list into `catalog\signed` with `tools\catalog-sign` (`keygen`, `assemble`, `keylist`, `manifest`).
3. Replace both values in `src\Revifox.Engine.Host\EngineHostTrustConfig.cs`.
4. Run `build-release.ps1 -PfxPath <your.pfx>` (or `-CertThumbprint`).

Please read the [brand policy](BRAND-POLICY.md) before distributing a changed version. After **2028-12-02** the shipped fix list's key list has expired and `build-release.ps1` stops at its fix-list check; remove `catalog\signed` (unsigned builds) or sign your own.

</details>

## Community

Revifox is free and open source. Support our development by joining the BlackCore community.

- BlackCore website: https://blackkcore.pages.dev/
- Telegram: https://t.me/B1ackCore
- Revifox website: https://revifox.pages.dev/

## License and credits

© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.

Revifox's original code is free software under the GNU General Public License, version 3 only (SPDX: `GPL-3.0-only`), distributed without any warranty. See [LICENSE](LICENSE). Third-party components keep their own licenses: [third-party notices](THIRD-PARTY-NOTICES.txt). Names and logos: [brand policy](BRAND-POLICY.md). Forks and pull requests are welcome: [contributing](CONTRIBUTING.md).

An [additional permission](LICENSE-EXCEPTION.txt) allows sharing Revifox together with the [Microsoft files](https://github.com/dotnet/core/blob/main/license-information-windows.md) it ships. BlackCore is the name used by Zekky. The logo and fox mark are all rights reserved.

[Installation](docs/INSTALL.md) · [Compatibility](docs/rc1/COMPATIBILITY.md) · [Release notes](docs/rc1/RELEASE-NOTES.md) · [Threat model](docs/security/threat-model.md) · [Public signing readiness](docs/packaging/PUBLIC-SIGNING.md) · [Decisions and known limits](docs/rc1/RELEASE-NOTES.md#decisions-and-known-limits)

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
