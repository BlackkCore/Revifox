# Changelog

All notable changes to Revifox are documented in this file.

## [1.0.1] - Security, Stability & Codebase Optimization

See the [release notes](docs/RELEASE-NOTES-1.0.1.md) for details and known limits.

- **Security:** admin-only Undo history with ownership checks and Undo target validation, trusted WinGet path only, junction-safe temp cleanup with a 24-hour minimum age, admin-only update staging, stricter O&O ShutUp10++ publisher check.
- **Fixes:** WinGet exit codes, partial and failed result reporting, service start types (including delayed start), DNS on non-English Windows and IPv6, Windows Update task folders, concurrent operations, version display.
- **Undo & Proof:** Undo All continues after partial failures and keeps the original saved values. History from 1.0.0 remains usable when it is trusted.
- **Codebase:** removed unreachable legacy projects, screens and installer tooling.
- **Languages:** engine messages and new Undo & Proof entries are available in English and Persian.

## [1.0.0] - Initial Public Release

### Distribution
- Portable-only Windows 11 x64 distribution (`Revifox-1.0.0-win-x64.zip`).
- Persistent settings in `%LocalAppData%\Revifox\settings.json` and SQLite Undo history / performance baselines in `%ProgramData%\Revifox\`.
- Release verification with `SHA256SUMS.txt`, GPG detached signatures (`.sig` + `Revifox-public-key.asc`), and ECDSA P-256 updater signatures (`.sig256`).

### Features
- **Scan & Boost:** Manual system scan covering temporary files, Prefetch, DirectX Shader Cache, Windows Error Reports, startup items, non-essential services, scheduled tasks, and gaming settings. Accurate severity/category classification (`Action Needed`, `Recommended`, `Optional`, `Maintenance`, `Healthy`, `Info`) with per-item selection.
- **Tweaks:** 69 WinUtil-compatible Windows tweaks with live state detection, descriptions, reversibility badges, search, and selection-only presets (`Standard (Recommended)`, `Minimal`, `Advanced`, `Select Installed Tweaks`, `Clear`).
- **Apps:** Unified WinGet application installer/updater (search, category filters, Installed Only, batch Install/Uninstall, Upgrade All) and Built-in Apps (AppX Removal) covering 34 preinstalled Windows 11 packages across 6 categories with essential-package protection, pre-install WinGet availability checks, and Microsoft Store fallback links.
- **Config & Updates:** Read-only active Windows Update profile detection, three selectable update profiles (`Windows Default`, `Recommended (Stable)`, `Disable Updates (NOT RECOMMENDED)`), Windows Optional Features (`.NET 3.5`, `WSL`, `Hyper-V`, `Windows Sandbox`, `DirectPlay`), System Restore Points, and built-in repairs (`DISM`, `SFC`, Network Reset, Windows Update Repair, WinGet Repair).
- **Undo & Proof:** Persistent operation history, individual Undo, Undo All / Revert All, exact previous-value restoration, and external-modification conflict detection.
- **Diagnostics & Before/After:** Collapsible real-time system diagnostics plus persistent Windows Before & After comparisons and DXGI/ETW Gaming Performance capture.
- **Localization & Themes:** English and Persian (RTL) UI with Dark, Light, and Follow Windows themes.
