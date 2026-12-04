# Revifox 1.0.1 Release Notes

**Optimize with proof.** © 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore. Free software under `GPL-3.0-only`.

The first public release of Revifox, a Windows 11 optimizer that shows its evidence and changes nothing without your approval.

> **Privately signed preview.** Revifox is signed with a private, self-signed certificate, not a publicly trusted one. See "Signing and trust" below.

## Install

1. Download `Revifox-1.0.1-x64.msi`, `revifox-private-release.cer` and `SHA256SUMS.txt`. Check the installer against `SHA256SUMS.txt` and the certificate against the fingerprint under "Signing and trust".
2. To allow changes, trust the certificate once: [installation guide](https://github.com/BlackkCore/Revifox/blob/main/docs/INSTALL.md).
3. Run the installer.

`Revifox-1.0.1-portable-win-x64.zip` scans and diagnoses only; it never changes anything.

## Highlights

### Diagnose first
- Health score, findings, startup list, live check and a timeline of when startup got slower.
- Every change is previewed, says whether it can be undone, and waits for your approval. Applying changes is off until you turn it on.
- English and Persian, in a simple or advanced view.

### Crash recovery and exact Undo
- The original value is saved before anything changes, and every change is journalled.
- Interrupted changes are recovered when the engine starts. One that cannot be checked or rolled back can be checked again, kept, or undone.
- Undo per change, and **Revert everything** with preview and confirmation.

### Account-specific journal protection
- A change to one account's own settings records that account; another account cannot undo or revert it.
- Standard users can approve with a separate administrator account.

### Security
- The elevated engine verifies its own signature and each launch uses a random pipe bound to the launched process.
- The fix list is signed; downgrades, replays, rogue signatures and tampered copies are refused.
- Program data folders must be administrator-owned.

### Built-in updater
- Checks this repository's releases on startup; you can turn that off, or check by hand. An available version and its notes appear under **Settings > Updates**.
- Stable releases by default; Beta and RC releases only if you switch them on.
- Nothing is downloaded or installed without your approval. The installer must match `SHA256SUMS.txt`, carry the pinned publisher signature and have the expected product identity and version. Downgrades are refused.
- The check sends GitHub what any web request does (your IP address) and the Revifox version. No usage data is collected.

## Supported Windows versions

Windows 11 x64.

| Windows 11 | What was run on 1.0.1 builds |
|---|---|
| 24H2 Enterprise, build 26100 (Windows Sandbox, networking disabled) | Install, recovery, apply, undo, revert everything, multi-account checks, uninstall, MSI Repair |
| 26H2 Pro, build 26300 (physical PC, read-only) | Automated tests and performance measurements; no system changes |

Other editions and versions are untested: Revifox asks you to accept that before applying a fix. Windows 10, Windows Server and 32-bit Windows are not supported for applying changes, and there is no native ARM64 package. Details: [compatibility](https://github.com/BlackkCore/Revifox/blob/main/docs/rc1/COMPATIBILITY.md).

## Verification status

- These files are built from the tagged commit by GitHub Actions, after the automated tests pass there.
- The Windows Sandbox runs were made on earlier 1.0.1 builds and were not repeated on these files.
- In-app download and installation of a newer release has **not** been tested, because no newer release exists yet.

## Signing and trust

- The files are signed in GitHub Actions with a private certificate held as a protected repository secret, and timestamped (RFC 3161).
- Windows does not trust the certificate until you import it. Importing it into **Trusted Root** means that PC accepts anything signed with its private key, so do this only on PCs you control and only if you accept that. Remove it again with the steps in the installation guide.
- The certificate's SHA-256 must be `19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C`.
- Do not turn off SmartScreen, Smart App Control or antivirus protection for Revifox. SmartScreen may warn; Smart App Control, if on, is expected to block this build (not tested). If your protection blocks it, do not install it.

## Decisions and known limits

- **Update notices** appear in Settings only; there is no pop-up.
- **In-app installation** works only on PCs where the certificate is trusted. Updating from the portable ZIP installs the full installer.
- **Revert on uninstall** runs as the system account: it leaves per-user changes and names them in its record. If a session holds the journal at that moment, nothing is reverted and the uninstall continues.
- **Fix list key** expires on 2028-12-02: after that a new installation cannot accept the shipped list.
- **Setup wizard** and applying changes on a physical PC were not tested.
- **Not on WinGet** yet.
- **Windows compatibility:** there is no installer OS block; unsupported systems stay behind the runtime safety gates.
- **Microsoft files:** the bundled Microsoft runtime files ship under their own licence texts and `LICENSE-EXCEPTION.txt`.
- **Logo:** all rights reserved; see the [brand policy](https://github.com/BlackkCore/Revifox/blob/main/BRAND-POLICY.md#logo-license).
- **Copyright holder:** BlackCore is the name used by Zekky.
