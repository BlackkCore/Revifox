# Revifox v1.0.1 Usage Guide

## Portable Setup & Persistence

Revifox v1.0.1 is distributed **exclusively as a portable ZIP** (`Revifox-1.0.1-win-x64.zip`) for Windows 11 x64. There is no installer.

1. Extract `Revifox-1.0.1-win-x64.zip` to a writable folder (for example, `C:\Tools\Revifox`).
2. Run `Revifox.App.exe` and approve the Windows UAC administrator prompt.
3. Settings are saved to `%LocalAppData%\Revifox\settings.json`.
4. Undo history and Before/After baselines are stored in `%ProgramData%\Revifox\` so they persist across restarts and portable updates.

To uninstall Revifox, revert any changes you do not wish to keep in **Undo & Proof**, then delete the extracted folder.

---

## Application Tabs

### 1. Scan & Boost
- Scanning is **manual only** — Revifox never scans or modifies your PC on startup.
- Click **Scan My PC** to inspect temporary files, Prefetch, DirectX Shader Cache, Windows Error Reports, startup items, non-essential services, scheduled tasks, and gaming settings.
- Findings are classified accurately:
  - **Action Needed** — actual detected issues
  - **Recommended** — beneficial optimizations supported by evidence (for example, Game DVR background capture when enabled)
  - **Optional** — user-dependent debloating or troubleshooting items (AppX apps, CEIP/Maps tasks, Prefetch, DirectX Shader Cache)
  - **Maintenance** — routine storage cleanup (Temp files, Error Reports)
  - **Healthy / Info** — correctly configured areas and informational readings
- Select individual items (or use **Select All** / **Clear Selection**) and click **Apply Changes**. Unselected items are never modified.
- **Note on storage cleanup:** Cleaning Temp, Prefetch, or DirectX Shader Cache reclaims disk space and does not increase FPS. Clearing DirectX Shader Cache causes games to recompile shaders on next launch, which can cause temporary stuttering.

### 2. Tweaks
- Browse or search 69 WinUtil-compatible Windows tweaks with live applied-state detection, descriptions, and reversibility indicators.
- Presets (**Standard (Recommended)**, **Minimal**, **Advanced**, **Select Installed Tweaks**, **Clear**) only change checkboxes — they never apply changes until you click **Apply Selected**.
- Use **Undo Selected** to revert supported tweaks.

### 3. Apps
- **App Installer (WinGet):** Search the catalog or all WinGet packages, filter by category or **Installed Only**, install/uninstall individual or selected apps, and run **Upgrade All**.
- **Built-in Apps (AppX Removal):** Manage 34 preinstalled Windows 11 apps across 6 categories. Essential Windows components are protected. When reinstalling a removed package, Revifox checks live WinGet availability first, offers an official Microsoft Store link if WinGet does not index the package (without falsely reporting installation success), or shows **Reinstallation Unavailable** for retired packages.

### 4. Config & Updates
- **Windows Update Profiles:** Read-only detection shows your active Windows Update state (including `Windows Update Disable is Active` if previously disabled). Select **Windows Default**, **Recommended (Stable)**, or **Disable Updates (NOT RECOMMENDED)** and click **Apply Profile** to switch. Deferral policies in Recommended (Stable) apply to Windows 11 Pro, Enterprise, and Education; Windows 11 Home ignores deferral policies.
- **Windows Optional Features:** Enable or disable `.NET Framework 3.5`, `WSL`, `Hyper-V`, `Windows Sandbox`, and `DirectPlay`.
- **Repairs & Restore Points:** Create/manage System Restore Points and run `DISM`, `SFC`, Network Reset, Windows Update Repair, and WinGet Repair.

### 5. Undo & Proof
- Displays every change applied by Revifox with its latest state.
- **Individual Undo** and **Undo All / Revert All** restore exact previous values recorded before the change.
- If you or Windows modified a setting outside Revifox after it was applied, Revifox detects the conflict and preserves your external change instead of overwriting it.

---

## System Diagnostics & Before/After

- **System Diagnostics** (collapsed by default inside Scan & Boost) displays live CPU/RAM usage, temperatures when exposed by WMI/hardware sensors (`Unavailable` when not exposed), disk capacity, SSD health, boot time, power plan, and resource-heavy processes.
- **Windows Before & After:** Save a baseline before optimizing, use your PC normally (across app restarts or Windows reboots), then record an After snapshot to compare. Incomparable workloads are marked inconclusive rather than claiming false gains.
- **Gaming Performance (DXGI/ETW):** Records frame-time metrics (Average FPS, 1% Low FPS, Frame Time, Stuttering) during a real DirectX session.

---

## Automatic Updates

- Revifox checks GitHub Releases (`BlackkCore/Revifox`) when enabled in **Settings > Updates** (you can disable automatic startup checks at any time).
- Updates are never installed silently. When you download an update, `PortableReleaseUpdater` verifies both `SHA256SUMS.txt` and the `.sig256` ECDSA P-256 signature before extracting the new portable version, preserving your settings and `%ProgramData%\Revifox\` history.

---

## Troubleshooting

- **Windows SmartScreen / Unknown Publisher warning:** Revifox does not use a commercial Authenticode certificate. Verify the download with `SHA256SUMS.txt` and GPG (`.sig`) as documented in [RELEASE-AND-VERIFY.md](RELEASE-AND-VERIFY.md). Do not disable Windows security protections.
- **WinGet unavailable:** On fresh or minimal Windows 11 installations, WinGet (App Installer) may need to be updated via Microsoft Store or repaired from **Config & Updates > WinGet Repair**.
- **Temperature reads `Unavailable`:** Some motherboards, laptops, and virtual environments do not expose thermal sensors to standard Windows WMI providers. Revifox intentionally reports `Unavailable` instead of inventing numbers.
- **Settings or Undo history location:** Settings live in `%LocalAppData%\Revifox\settings.json`; Undo history and baselines live in `%ProgramData%\Revifox\`.
