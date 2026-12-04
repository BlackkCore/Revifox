# Revifox 1.0.1 Compatibility & Performance Evidence

Windows 11 x64 is the target platform. Windows 10, 32-bit, and Windows Server are untested and out of scope for Apply (no MSI OS launch condition blocks installation; L5 is intentionally excluded, and existing runtime compatibility & safety gates are preserved).

---

## 1. Install, Launch, Scan, and E2E Verification Matrix

| Windows 11 x64 | OS Build | Environment | What Was Actually Executed on 1.0.1 |
|---|---|---|---|
| **24H2 Enterprise** | 26100 | **Windows Sandbox** (disposable VM, networking disabled) | Silent clean install (`Revifox-1.0.1-x64.msi`), H4 license verification (MSI + portable ZIP), L2 dev-mode exclusion, M6 battery watcher XML audit, L6 MSI Repair restoring deleted `\Revifox\RevifoxWatcher` task, L3 unsigned engine self-signature refusal, E5 signed catalog v1 → v2 atomic upgrade + downgrade/rogue rejection (54 entries), H1 startup crash recovery + `UnresolvedRecovery` block + `KeepCurrent`, H2/M1 standard-user (`rvfstd`) over-the-shoulder IPC to elevated admin engine + pipe-squatter PID rejection, real live Apply (`disable-transparency-effects`, `reduce-menu-show-delay`; `enable-usb-selective-suspend-dc` already at target), H3 `applied-changes.json` export & standard-user read + admin journal ACL block, E6 live `RevertAll` clean restoration, clean uninstall |
| **26H2 Pro** | 26300 | **Physical PC** | Read-only, zero OS mutations: full solution Release build (`-warnaserror`), unit/integration/security/UI test suites, NuGet `--locked-mode` restore & vulnerability scan, `winget validate`, and M8 performance suite (`measure-ui.ps1`, `measure-idle-cpu.ps1`, `measure-watcher.ps1`). Tested by hand: install with the setup wizard, one change applied and undone |
| **24H2 Home / Pro / Education** | 26100 | Not directly tested | Expected to scan and offer the 22 open reversible fixes behind the explicit *"Not tested on your Windows version or edition"* acceptance warning |
| **25H2 (Home / Pro / Enterprise / Education)** | 26200 | Not directly tested | Expected to scan and offer the 22 open reversible fixes behind the explicit acceptance warning |
| **26H2 (Home / Enterprise / Education)** | 26300 | Not directly tested | Expected to scan and offer the 22 open reversible fixes behind the explicit acceptance warning |
| **ARM64 (all Windows 11)** | — | Not built / not run | No native ARM64 package yet (requires `Microsoft.VisualStudio.Component.VC.Tools.ARM64`); ARM64 remains scan-and-preview only |

> **Honesty notice (E2):** Only environments actually executed above are marked as tested. Windows Sandbox always runs Windows 11 Enterprise 24H2 (build 26100), even on a Windows 11 Pro 26H2 host. No compatibility testing is claimed for Home, Pro, Education, or 25H2/26H2 Apply paths that were not executed on those editions.

---

## 2. Catalog Breakdown (54 Entries in 1.0.1)

| Category | Count | Details |
|---|---|---|
| **Open reversible fixes with real-Windows test record (24H2 Enterprise)** | **16** | `disable-ac-usb-selective-suspend`, `disable-background-game-recording`, `disable-ceip-consolidator-task`, `disable-downloaded-maps-service`, `disable-game-bar-startup-tips`, `disable-game-capture`, `disable-game-dvr-capture-hook`, `disable-transparency-effects`, `disable-window-animations`, `enable-game-mode-auto`, `lower-ac-processor-min-state`, `reduce-menu-show-delay`, `set-ac-display-timeout-15m`, `set-ac-sleep-timeout-30m`, `set-dc-display-timeout-5m`, `set-dc-sleep-timeout-15m` |
| **Open reversible fixes without a test record** | **6** | `disable-adobe-arm-service` (Manual, NeedsOk with security-update warning), `disable-bluetooth-support-no-adapter`, `disable-print-spooler-no-printers`, `disable-shell-tips-and-suggestions`, `disable-windows-search-indexing`, `enable-usb-selective-suspend-dc` |
| **Preview-only (irreversible / debloat / cleanups)** | **14** | Package removals and temp cleanups stay preview-only (3 obsolete debloat entries removed in 1.0.1: `remove-mixed-reality-portal-package`, `remove-3d-viewer-package`, `remove-movies-tv-package`) |
| **Preview-only (startup apps)** | **17** | 16 listed entries + 1 discovered-startup template (`disable-adobe-arm-startup` re-tiered to NeedsOk with security-update warning in 1.0.1) |
| **Preview-only (restricted hardware setting)** | **1** | `enable-hardware-gpu-scheduling` remains preview-only on all PCs under existing rules |
| **Removed in 1.0.1 (M3 / L9)** | **7** | 4 obsolete Google Update entries (`disable-google-update-service`, `disable-google-update-manual-service`, `disable-google-update-core-task`, `disable-google-update-ua-task`) + 3 obsolete debloat entries |

---

## 3. Performance Measurements (M8 — Physical Hardware vs. Sandbox)

All figures below were measured on **physical hardware** (Windows 11 Pro 26H2 build 26300, x64, 16 logical processors) using the published **Revifox 1.0.1 Release `win-x64` production build** (`ReadyToRun` UI + `Native AOT` Watcher, read-only against `%TEMP%` paths; never installed on host). These are **physical-hardware measurements**, distinct from Windows Sandbox guest runs.

### 3.1 UI Startup, Memory, and Idle CPU (`Revifox.App.exe`)

| Metric | Target / Budget | 1.0.1 Before M8 Optimization | **1.0.1 Final (Lazy Updater + Idle Trim)** | Status |
|---|---|---|---|---|
| Warm startup (median, runs 2–4) | `<= 1500 ms` | 1,034 ms | **768 ms** (min 732 ms, max 799 ms) | **PASS** |
| Warm working set (runs 2–4) | `<= 150 MiB` normal use | 159.3–160.6 MiB | **135.0–137.6 MiB** | **PASS** |
| Cold run 1 peak working set (incl. first-run Defender scan) | `<= 200 MiB` ceiling | 172.0 MiB | **153.6 MiB** | **PASS** (ceiling) |
| Private bytes (warm runs 2–4) | Informational | 102.3–103.9 MiB | **93.7–94.1 MiB** | Improved (-9 MiB) |
| Idle CPU (15 s quiet window after 8 s settle) | ~0% idle | 250.0 ms (1.67% of 1 core / 0.104% machine) | **15.6 ms (0.10% of 1 core / 0.007% machine)** | **PASS** |

*Root cause fixed in M8:* `LiveGitHubAppUpdateService` previously instantiated `HttpClient` + `SocketsHttpHandler` eagerly during `ShellHost` startup, pulling in the HTTP/TLS stack (~23 MiB working set) and connection-pool timer ticks even when no update check ran. Making `LiveGitHubAppUpdateService` lazy and calling `MemoryTrimmer.AfterIdle()` after initial window display resolved both regressions.

### 3.2 Watcher Footprint (`Revifox.Watcher.exe` Native AOT, 5 Runs)

| Metric | Target / Budget | **1.0.1 Physical-Hardware Measured** | Status |
|---|---|---|---|
| Worst-case CPU time (run 1 create / steady max) | `<= 2.0 s` | **0.125 s** create / **0.062 s** steady | **PASS** |
| Worst-case peak working set | `<= 30 MiB` | **21.2 MiB** (20.1–21.2 MiB across 5 runs) | **PASS** |
| Bytes written (DB + WAL + SHM delta) | `<= 1.0 MiB` | **0.148 MiB** create / **0.000 MiB** steady | **PASS** |
| Wall time (steady runs 2–5) | `<= 60 s` (`PT1M` limit) | **247–267 ms** | **PASS** |
