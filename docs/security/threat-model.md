# Threat Model — Revifox (1.0.1)

Last reviewed: 2026-12-04 · Applies to: Revifox 1.0.1 (Windows 11 x64, per-machine MSI + scan-only portable ZIP).

## 1. Scope and Assumptions

**In scope:** the three shipped executables (`Revifox.App.exe`, `Revifox.Engine.Host.exe`, `Revifox.Watcher.exe` + `Revifox.Probes.exe`), the admin-only engine data directory (`%ProgramData%\Revifox\engine`), the measurements directory (`%ProgramData%\Revifox\measurements`: standard users read it, the LOCAL SERVICE watcher modifies it), the engine results directory (`%ProgramData%\Revifox\export`: only SYSTEM and Administrators write, standard users read), the non-elevated user-file quarantine (`%LocalAppData%\Revifox\quarantine`), the signed catalog pipeline (authoring → lint → offline ECDSA P-256 signing → atomic install/upgrade → verification), the MSI installer, the GitHub Releases update checker/verifier, and exported diagnostic reports.

**Attackers considered:**
- **A1 — malicious code running as a standard user** (malware, compromised user app, malicious browser helper). Primary goal: local privilege escalation to Administrator/SYSTEM.
- **A2 — a network attacker** between the client and GitHub Releases (or any future update endpoint).
- **A3 — a compromised hosting account or release server** serving tampered installers, checksums, or catalogs.
- **A4 — a malicious contributor** submitting unsafe catalog entries or code.
- **A5 — a compromised CI runner or transitive NuGet dependency**.
- **A6 — a third party** receiving a user-exported diagnostic report.

**Out of scope:** an attacker who already holds Administrator or SYSTEM privileges on the host, physical/DMA attacks, kernel vulnerabilities, or compromise of Windows itself.

---

## 2. Assets

1. **System integrity** (services, scheduled tasks, registry settings, startup entries modified by the elevated engine).
2. **User files** (quarantined and cleaned files under the user's profile).
3. **Change journal integrity** (exact original-state records required for safe Undo and Revert Everything).
4. **Catalog trust** (only reviewed, signed, non-security-weakening declarative operations may execute).
5. **Signing keys** (offline ECDSA P-256 catalog root key, short-lived catalog leaf keys, Authenticode code-signing key).
6. **User privacy** (local scan history, installed applications, and exported reports; zero telemetry).

---

## 3. Architecture and Trust Boundaries

```text
 Standard-user side                             │ Privileged side (Admin / SYSTEM / LOCAL SERVICE)
                                                │
  Revifox.App.exe (unelevated user)             │  Revifox.Engine.Host.exe (elevated on demand via UAC)
   ├─ Read-only probes (Revifox.Probes.exe)     │   ├─ Self-signature check at IPC startup
   ├─ User quarantine (%LocalAppData%\Revifox)  │   ├─ Crash recovery before accepting requests
   ├─ Reads export\applied-changes.json         │   ├─ Named pipe IPC: unpredictable 128-bit per-launch
   ├─ GitHub Release updater (HTTPS + SHA-256   │   │  pipe name, bound to launched engine PID
   │  + Authenticode + pinned publisher + MSI)  │   ├─ Executes signed declarative catalog ops only
   └─ Launches Engine via ShellExecute("runas")─┼──►├─ Admin-only data dir (%ProgramData%\Revifox\engine)
                                                │   │  (ACL: SYSTEM + Administrators FullControl only)
                                                │   └─ Exports verified changes to export\applied-changes.json
                                                │
                                                │  Revifox.Watcher.exe (scheduled task, LOCAL SERVICE)
                                                │   └─ Read-only boot/health sampler → measurements\
```

Key boundaries:
- **B1 (User → Elevated Engine):** UAC elevation + unpredictable per-launch named pipe + bidirectional process identity verification.
- **B2 (User-writable paths → Privileged execution):** Protected install directory (`InstallDestinationPolicy`), admin-only `%ProgramData%\Revifox\engine`, no-follow file/reparse checks.
- **B3 (Network → App Updater):** HTTPS-only GitHub Releases API/downloads in `Revifox.App` (never in the elevated engine host), verified by SHA-256 + Authenticode + pinned publisher thumbprint + MSI `UpgradeCode`/monotonic version before launch.
- **B4 (Catalog authoring → Engine execution):** Declarative schema, security content linter (including updater-safety rules), offline ECDSA P-256 root/leaf verification, atomic monotonic catalog upgrades.
- **B5 (CI & Dependencies → Release):** Pinned GitHub Action commit SHAs, locked NuGet restores (`packages.lock.json`), vulnerability scanning, release signing in GitHub Actions, in the protected `release` environment (reviewer approval, `main` only).

---

## 4. Threats and Mitigations (1.0.1)

| # | Threat (STRIDE) | Attacker | Mitigation | Verification |
|---|---|---|---|---|
| T1 | Unauthorized process connects to the elevated engine pipe (Elevation) | A1 | Engine starts per session via UAC with an unpredictable 128-bit random pipe name (`EnginePipe.GenerateSessionPipeName`) and handshake nonce. Server verifies caller SID (or caller session + image path in trusted install dir + Authenticode signature matching pinned publisher), enforces single-instance pipe ACL, and exits on idle or disconnect. | `Revifox.Ipc.Tests`, `Revifox.Security.Tests`, Sandbox UAC tests |
| T1b | Pipe squatting / fake engine impersonation (Spoofing / Tampering) | A1 | `Revifox.App` never connects passively to a predictable pipe name. It only connects to the random per-launch pipe it passed to `ShellExecute("runas")`, retains the launched `Process` handle until the stream closes (preventing PID reuse), and verifies `GetNamedPipeServerProcessId` matches the live launched PID in the same Windows session (plus executable path and elevation token whenever cross-account ACLs permit `OpenProcess`, supporting standard-user over-the-shoulder UAC safely). | `EngineClientTests` adversarial suite, Sandbox standard-user UAC test |
| T2 | Malicious UI automation drives the engine to weaken security (Elevation / Tampering) | A1 | Engine executes only a closed declarative op set identified by catalog entry IDs. Catalog linter blocks ops touching Defender, Firewall, UAC, SmartScreen, BitLocker, VBS/HVCI, or Windows Update, and prohibits disabling security updaters or marking them Safe. Live changes require admin-only opt-in, signed catalog, unmanaged PC, reversible original-state snapshot, and explicit preview approval. | `Revifox.Catalog.Tests`, `Revifox.Engine.Tests` |
| T3 | Replace engine or watcher binary to run attacker code privileged (Elevation) | A1 | `InstallDestinationPolicy` (enforced in WiX `SetupActions`, `Revifox.App`, and `Revifox.Engine.Host`) requires a local NTFS/ReFS directory with no junctions/reparse points, admin-owned, and no standard-user writable ancestors. Scheduled task points to the absolute installed path. `Revifox.Engine.Host` verifies its own Authenticode + pinned publisher signature before starting IPC. | `InstallerAndWatcherTaskSecurityTests`, `EngineHostEntryPointSecurityTests` |
| T4 | DLL search-order hijacking (Elevation) | A1 | Self-contained install into the protected directory (`SetDefaultDllDirectories` / safe search). Portable scan-only ZIP excludes `Revifox.Engine.Host.exe`, engine assemblies, and watcher entirely. | `build-release.ps1` verification, `Revifox.Security.Tests` |
| T5 | Symlink/junction in cleanup target redirects elevated delete (Tampering / Elevation) | A1 | Cleanup locations are engine-defined; reparse points are never followed; targets are opened by handle with no-follow, final path verified inside intended root, and deleted by handle. User temp cleanup stays unelevated. | `Revifox.Quarantine.Windows.Tests`, `Revifox.Security.Tests` |
| T6 | Tamper with journal so Undo writes attacker values (Tampering / Elevation) | A1 | Journal SQLite DB and catalog cache reside exclusively in `%ProgramData%\Revifox\engine` with protected non-inheriting NTFS ACL (`SYSTEM` + `Administrators` FullControl only). Journal rows carry a SHA-256 hash chain and immutable `change_policies`; recovery verifies journal integrity before trusting state. Read-only Results consume a separate exported summary (`export\applied-changes.json`) that the engine never reads back; see T21. | `Revifox.Engine.Tests`, `Revifox.Security.Tests` |
| T7 | TOCTOU swap of service/registry/task/file between check and apply (Tampering) | A1 | `WindowsSystemAdapter` re-validates target identity, policy, dependencies, and catalog authorization immediately before mutation using handle-bound Win32 APIs where supported (`OpenServiceW`, `RegOpenKeyExW`, handle-bound file identity checks). | `Revifox.Engine.Tests`, `Revifox.Engine.Windows.Tests` |
| T8 | Malicious or outdated catalog entry (Tampering) | A4 | Entries are strictly declarative JSON; `CatalogLinter` rejects security-weakening targets, obsolete updaters, disabled updaters, and invalid tiers. Offline ECDSA P-256 signing is separated from authoring. | `Revifox.Catalog.Tests` |
| T9 | Tampered, downgraded, or replayed catalog (Tampering) | A2, A3 | ECDSA P-256 root key pinned in `EngineHostTrustConfig.ProductionRootPublicKeyHex`, delegating to short-lived leaf keys (`root.cert.json`), SHA-256 manifest, and monotonic catalog version stored in admin-only directory. Atomic catalog upgrade (`--catalog-sync`) rejects older/invalid/rogue bundles, refuses to overwrite a tampered store (fail-closed), and preserves `last-good` and prior-version Undo compatibility. | `Revifox.Catalog.Tests`, `EngineHostEntryPointSecurityTests` |
| T10 | Freeze attack withholding catalog revocations (DoS / Tampering) | A3 | Short-lived signed `timestamp.json` surfaces staleness warnings and blocks automatic `ReApply` when stale or offline. | `Revifox.Catalog.Tests`, `Revifox.Engine.Tests` |
| T11 | Malicious or downgraded app update (Tampering / Elevation) | A2, A3 | Elevated engine contains **zero** network/update download code. Unelevated `Revifox.App` checks GitHub Releases over HTTPS only and orders versions by SemVer 2.0 (blocks downgrades and same-version). It requires `SHA256SUMS.txt`, then checks the SHA-256, Authenticode signature + pinned publisher (`Branding.ProductionPublisherThumbprints`), MSI `UpgradeCode`, `ProductVersion` and full version (`RevifoxSemVer`). Immediately before `msiexec` it reopens the file without write or delete sharing, checks the path for reparse points, re-checks the hash and signature, holds the file until setup ends, and hands `msiexec` the held handle's own resolved path. Setup refuses a lower numeric version (`AllowDowngrades="no"`) and a lower SemVer of the same numeric version. **Residual:** if setup closes the app while installing, the hold ends with it; code already running as the same user could then try to swap the file. | `Revifox.App.Tests` (`GitHubReleaseUpdaterTests`) |
| T12 | Signing key compromise or expiration (Spoofing / Availability) | A3, A5 | The offline ECDSA P-256 fix-list root key is separate from the code-signing key. The code-signing PFX and its password are secrets of the `release` environment, which needs a reviewer's approval and accepts only `main`. Treat access to this repository as access to the key; if it leaks, replace the certificate (a self-signed one cannot be revoked). The app can trust more than one certificate, so a new one is introduced by first releasing a version that accepts both. RFC 3161 timestamps are used so signatures are expected to stay valid after the certificate expires (not tested). Signing runs in-process, which keeps the PFX password off command lines and the key out of certificate stores. | `release.yml`, `sign-files.ps1`, `WinVerifyTrustSignatureVerifier` |
| T13 | Compromised CI or vulnerable dependency (Tampering) | A5 | GitHub Actions are pinned to 40-character commit SHAs; NuGet restores are locked (`packages.lock.json`, `dotnet restore --locked-mode`); CI fails on any known vulnerable package; each release has a CycloneDX 1.5 SBOM. The CI workflow has read-only access and no signing key. Only the release workflow's signing job gets the key, after a reviewer approves it; that job can also write to the repository, to create the draft release. | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `packages.lock.json` |
| T14 | Quarantine restore redirects writes to sensitive path (Tampering) | A1 | User-file quarantine operates solely in `%LocalAppData%\Revifox\quarantine` as the unelevated user; refuses reparse points, uses handle-bound file identity + CAS generation manifests + deletion receipts, and requires explicit overwrite confirmation. | `Revifox.Quarantine.Tests`, `Revifox.Quarantine.Windows.Tests` |
| T15 | Exported report leaks PII or software inventory (Info Disclosure) | A6 | Report generator uses an explicit allow-list (scores, metrics, counts); omits machine/user names and serials; previewed before sharing. | `Revifox.Diagnostics.Tests`, `Revifox.App.Tests` |
| T16 | Cross-user leakage or tampering on shared PCs (Info Disclosure / Tampering) | A1 | Settings, scan history and quarantine stay in each user's profile. When the engine does not run as the signed-in user it refuses per-user (HKCU) settings and says so; startup items are bound to the launching user's SID and Revert Everything skips other users' startup items. Each journalled change records the account it belongs to (the SID, or "machine"); Undo, Recovery, Keep Current and Revert Everything leave another account's per-user changes alone. Per-user changes recorded by earlier releases have no account and are likewise left alone. | `Revifox.Engine.Tests`, `Revifox.Security.Tests` |
| T17 | Active content injection from catalog or Windows event text (Tampering) | A3, A4 | WPF renders all catalog descriptions, event messages, and registry-derived names as plain `TextBlock` text (length-capped at 256 chars for untrusted strings); no HTML/script evaluation. | `Revifox.App.Tests` |
| T18 | Engine abused as a LOLBin by scripts (Elevation) | A1 | Engine requires Administrator privileges and exposes only fixed, narrow verbs (`--ipc-session`, `--opt-in-on/off`, `--register-watcher-task`, `--uninstall-revert`, `--catalog-sync`, `--update-recover`, `--update-apply-staged`). Production builds compile out all dev/fixture/gallery/verify flags via `REVIFOX_PRODUCTION_RELEASE`. | `EngineHostEntryPointSecurityTests` |
| T19 | Watcher degrades boot or drains laptop battery (DoS) | — | Scheduled task runs as least-privilege `LOCAL SERVICE`, delayed 3 minutes (`PT3M`), low priority (`Priority=7`), `WakeToRun=false`, hard 1-minute timeout (`PT1M`), `IgnoreNew` overlap policy, and exits after each run. Battery starts are enabled so laptops record boot baselines without waking or looping; MSI Repair restores missing tasks. | `InstallerAndWatcherTaskSecurityTests`, `measure-watcher.ps1` |
| T20 | Crash or power loss mid-apply leaves inconsistent state (Tampering of state) | — | Durable SQLite journal state machine (`Planned → OriginalRecorded → Applying → Applied → Verified`). Production engine automatically runs `Recovery.Run` before accepting IPC requests and before `--uninstall-revert`, surfaces recovery outcomes and conflicts in the UI, and blocks unsafe new live `ApplyBatch` operations (`ErrorCode.UnresolvedRecovery`) while unresolved rows remain. | `Revifox.Engine.Tests`, `EngineHostEntryPointSecurityTests`, Sandbox crash-recovery test |
| T21 | Redirect the elevated write of the exported results through a link (Tampering / Elevation) | A1 | The export lives in its own folder that only SYSTEM and Administrators can write. Before each write the engine checks the folder and its parent are administrator-owned, the ACL is exact and no reparse point is on the path; otherwise it does not export. | `Revifox.Engine.Windows.Tests`, `Revifox.Security.Tests`, Sandbox |
| T22 | An interrupted or failed change cannot be resolved, so it blocks every later change (Denial of service) | — | Recovery turns unverifiable rows into a decision the user can take: Retry, Keep Current (system untouched) or Undo (only while the current value still equals the applied one). Journalled originals are never rewritten. | `Revifox.Engine.Tests` (`StuckRecoveryTests`, crash sweep) |
| T23 | A standard user creates `%ProgramData%\Revifox`, or a folder in it, before setup does, and so owns what the elevated engine trusts: trust settings, journal, opt-in, catalog cache, staged updates (Elevation / Tampering) | A1 | ProgramData lets any user create folders. Setup, as SYSTEM and before writing there, and the engine, on every run, require the root and the folders in it to be owned by SYSTEM, Administrators or TrustedInstaller, with protected DACLs (root: users read only). A folder another account owns is refused; ownership is never taken over, because handles opened earlier keep their access. | `Revifox.Security.Tests` (`DataDirectoryAndJournalSecurityTests`, `InstallerAndWatcherTaskSecurityTests`), Windows Sandbox |

---

## 5. Remaining Risks

1. **Same-privilege attacker:** Anyone who already has Administrator or SYSTEM rights can modify the journal, catalog store, or system directly (out of scope).
2. **Standard-user UI automation:** Malware running inside the user's own desktop session can still send input to Revifox's UI, though elevation still triggers UAC and impact is bounded by T2 (declarative reversible ops, no security weakening, full journaling).
3. **Narrow kernel race windows:** On real Windows (`WindowsSystemAdapter` and `WindowsFileSystem`), SCM, Registry, Task Scheduler, and NTFS do not provide cross-subsystem atomic kernel transactions. Revifox narrows this window via open handles, identity verification, and pre-mutation re-checks, but a tiny kernel race remains between validation and commit.
4. **Offline catalog revocation:** Completely offline machines do not receive catalog revocations or newer signed catalogs until an updated installer or signed catalog bundle is applied.
5. **External drift before Undo:** If Windows Update or another tool modifies a target after Revifox changed it, Undo detects the drift as a `Conflict` rather than silently overwriting the external change; the user decides whether to keep the current value (`KeepCurrent`) or resolve manually.
6. **SmartScreen / Smart App Control on privately signed builds:** Until Revifox uses a publicly trusted code-signing certificate, private self-signed builds require explicit trust import and are expected to be blocked when Windows Smart App Control is enforced.
7. **GitHub Release updater:** `Branding.GitHubRepositoryUrl` names the official repository, and the app asks `api.github.com` for releases on startup (the user can turn this off in Settings). Nothing is downloaded or run without the user's approval. A fork sets its own repository, or an empty value to keep the updater inactive.
8. **Boot-performance Event Log privilege:** Reading `Microsoft-Windows-Diagnostics-Performance/Operational` requires Administrator rights; when the least-privilege `LOCAL SERVICE` watcher cannot read that channel, Revifox reports the measurement as unavailable rather than guessing.
9. **Build and signing share one job step:** the key file exists on the build machine while the release is built, so malicious build-time code in a dependency could reach it.

---

## 6. Review Cadence

Revisit this threat model whenever a new network endpoint is added, the catalog operation schema expands, a public signing provider changes the publisher verification model (e.g., Azure Trusted Signing short-lived leaf certificates), or a security regression test fails.
