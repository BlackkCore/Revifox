# Installing Revifox 1.1.0

1. From [github.com/BlackkCore/Revifox/releases](https://github.com/BlackkCore/Revifox/releases/latest), download **`Revifox-Setup-x64.exe`**. It is the only file you need.
2. Double-click it, approve the Windows administrator prompt and choose **Install**. Tick the box if you also want a desktop shortcut.
3. Open **Revifox** from the Start menu. To let it change anything, turn on **Settings > Allow Revifox to make changes**.

You need Windows 11 (build 22000 or newer), a 64-bit Intel or AMD processor and an NTFS system drive. Setup normally needs an internet connection: it fetches the newest signed approval for this release, because the one inside the file expires within 30 days of the release.

Coming from 1.0.x? 1.1.0 needs a clean installation: read [moving from 1.0.x](MIGRATION.md) first.

## What Windows may warn about

Revifox has no public code-signing certificate, so Windows shows **Unknown Publisher** and SmartScreen may warn you. Smart App Control, WDAC or AppLocker may block the file. Do not turn a protection off for Revifox.

Download it only from the release page above, typed or bookmarked by you, never from a mirror or a link in a message. There is no second, independent place to compare against: if the project's GitHub account were taken over, a first installation could be misled. To check that your download is not damaged, compare `Get-FileHash Revifox-Setup-x64.exe` with the SHA-256 shown beside the file on the release page.

## Uninstall

Open Windows **Settings > Apps > Installed apps**, find Revifox and choose **Uninstall**. It works offline.

Undo your changes first (**Revert all changes** in the app). While a change is still unresolved, uninstalling is refused so you cannot lose the way back. If you cannot settle it, run `.\Revifox-Setup-x64.exe --helper`: that removes the app and keeps the part that can undo.

Revifox's data in `C:\ProgramData\Revifox` and your scan history stay after uninstall.

1.1.0 was published again on 11 December 2026. The app does not offer it as an update, because the number is the same: if you have the first download, run the new setup file once. The first one also left Windows waiting for a restart after uninstalling, and nothing can be applied until you restart.

## Repair

Run the setup file of your installed version again and choose **Install**. A newer setup file upgrades.

If an install, update or removal stops part way, Revifox does not start until it has finished: run the same setup file again (or uninstall again).

## Updates

**Settings > Updates** downloads the next signed release from GitHub Releases and starts the installed verifier, which asks for administrator rights and checks the signature chain itself. A tampered, older or revoked release is refused. Turn the automatic check off there if you prefer.

The fix list is confirmed by small signed files published at least weekly. Offline, or if they stop, Revifox keeps scanning, undoing and recovering, and offers no new changes until it can confirm the list again.

## Advanced

From PowerShell, the setup file takes two options:

- `--helper` installs only the part that runs as administrator and the recovery decoder, for use with the `portable-helper` ZIP of the same version.
- `--recover` is only for the case where a security advisory in the repository announces that Revifox's signing keys were replaced. It trusts the new keys the way a first installation does, and a taken-over account could publish a false advisory. **Do not run it on the advisory alone.** Confirm the replacement with the project owner some other way first. It keeps your recovery records and the revocations already on the PC, and never accepts the old keys again.

The other files on a release are what the setup, the updater and the portable editions use.

## Portable ZIPs

Check a ZIP's SHA-256 against the one on the release page **before** you extract and run it (`Get-FileHash <file>`).

- `portable-helper`: scans and diagnoses on its own and changes nothing. Beside an installed Revifox of the same version it can also preview, apply and undo, as long as no file in its folder was added, removed or edited.
- `portable-diagnosis-only`: scans and diagnoses. It never uses the administrator part, even when one is installed.
