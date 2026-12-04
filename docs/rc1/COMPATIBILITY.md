# Revifox 1.0.1: tested Windows versions and performance

Revifox is made for Windows 11 x64. Windows 10, 32-bit Windows and Windows Server are untested, and applying changes is not supported there. The installer does not block them; Revifox's own safety checks decide what can be changed.

## What was tested

| Windows 11 x64 | Build | Where | What was run |
|---|---|---|---|
| 24H2 Enterprise | 26100 | Windows Sandbox, networking off | Silent install, repair (it restores a deleted background task) and uninstall; licence files in both packages; the background task's battery settings; an unsigned engine refusing to start; updating the fix list and rejecting old or forged ones; recovery after a crash; a standard user approving with an administrator account, with a fake engine connection rejected; applying `disable-transparency-effects` and `reduce-menu-show-delay` (`enable-usb-selective-suspend-dc` was already set); Revert everything; the change record staying closed to standard users |
| 26H2 Pro | 26300 | Physical PC | Install with the setup wizard, one change applied and undone. Build with warnings as errors, automated tests, package vulnerability check, `winget validate` and the performance measurements below, none of which changed the system |

The Sandbox tests, automated runs and measurements used earlier 1.0.1 builds. The install, apply and undo on 26H2 Pro used the published files.

## Not tested

| Windows 11 | Build | What to expect |
|---|---|---|
| 24H2 Home, Pro, Education | 26100 | Scans, and offers the 22 reversible fixes after you accept **Not tested on your Windows version or edition** |
| 25H2, all editions | 26200 | The same |
| 26H2 Home, Enterprise, Education | 26300 | The same |
| ARM64 | any | There is no ARM64 package yet; scan and preview only |

Windows Sandbox always runs Windows 11 Enterprise 24H2, even on a newer PC.

## The fix list (54 entries)

| Group | Count | Details |
|---|---|---|
| Reversible fixes tested on Windows 11 24H2 Enterprise | 16 | `disable-ac-usb-selective-suspend`, `disable-background-game-recording`, `disable-ceip-consolidator-task`, `disable-downloaded-maps-service`, `disable-game-bar-startup-tips`, `disable-game-capture`, `disable-game-dvr-capture-hook`, `disable-transparency-effects`, `disable-window-animations`, `enable-game-mode-auto`, `lower-ac-processor-min-state`, `reduce-menu-show-delay`, `set-ac-display-timeout-15m`, `set-ac-sleep-timeout-30m`, `set-dc-display-timeout-5m`, `set-dc-sleep-timeout-15m` |
| Reversible fixes not tested yet | 6 | `disable-adobe-arm-service` (Manual, NeedsOk with security-update warning), `disable-bluetooth-support-no-adapter`, `disable-print-spooler-no-printers`, `disable-shell-tips-and-suggestions`, `disable-windows-search-indexing`, `enable-usb-selective-suspend-dc` |
| Preview only: package removals and temporary-file cleanups | 14 | These cannot be undone |
| Preview only: startup apps | 17 | 16 listed apps and a template for apps found on your PC |
| Preview only: hardware-accelerated GPU scheduling | 1 | `enable-hardware-gpu-scheduling`, on every PC |

## Performance

Measured on a physical PC (Windows 11 Pro 26H2, build 26300, 16 logical processors) with an earlier 1.0.1 release build.

### The app

| Measure | Target | Result |
|---|---|---|
| Warm start (median) | 1500 ms or less | 768 ms (732 to 799 ms) |
| Memory in normal use | 150 MiB or less | 135.0 to 137.6 MiB |
| Peak memory on first start, including the Defender scan | 200 MiB or less | 153.6 MiB |
| Private bytes | no target | 93.7 to 94.1 MiB |
| CPU while idle (15 seconds) | close to zero | 15.6 ms (0.007% of the PC) |

### The background watcher (5 runs)

| Measure | Target | Result |
|---|---|---|
| CPU time | 2 s or less | 0.125 s first run, 0.062 s after |
| Peak memory | 30 MiB or less | 21.2 MiB at most |
| Data written | 1 MiB or less | 0.148 MiB first run, nothing after |
| Run time | 60 s or less | 247 to 267 ms |
