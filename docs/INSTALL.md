# Installing Revifox (privately signed)

This build is signed with a **self-signed certificate** made for private use, not by a public certificate authority. Windows does not trust it until you say so, once on each PC. Without that step Revifox installs and scans, but Preview, Apply and Undo stay closed.

| | |
|---|---|
| Certificate | `revifox-private-release.cer`, subject `CN=Revifox Private Release` |
| SHA-256 | `19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C` |
| SHA-1 (Windows calls it "Thumbprint") | `1E71BED34C1AF5543D8AB4A99BA1C9B8D6C0B8CB` |
| **Certificate expires** | **2029-12-02 16:19 UTC** |
| **Fix list key expires** | **2028-12-02** |

## Before you trust it

Trusting this certificate means the PC accepts anything signed with its private key as coming from a verified publisher. The certificate is limited to code signing and cannot issue other certificates. Import it only on PCs you control, and keep the private key (it is not in any release file) private.

**Smart App Control:** if it is **On** (Windows Security > App & browser control > Smart App Control), it is expected to block this build, because only certificates from public authorities count there. This was not tested. Changing that setting is your decision.

## Updates

Revifox checks this repository's GitHub Releases when it starts; an available version is shown under **Settings > Updates**. Turn the automatic check off there, or check by hand. Pre-releases (Beta, RC) are offered only if you switch them on. Download and installation need your approval, and the installer is refused unless its SHA-256 matches `SHA256SUMS.txt` and it is signed by the pinned publisher certificate, so in-app installation works only on PCs where you trusted the certificate. Updating from the portable ZIP installs the full installer.

## Install

1. Check the files against `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash .\Revifox-1.0.1-x64.msi, .\revifox-private-release.cer -Algorithm SHA256
   ```

2. In PowerShell **run as administrator**, from the folder that holds the files:

   ```powershell
   Import-Certificate -FilePath .\revifox-private-release.cer -CertStoreLocation Cert:\LocalMachine\Root
   ```

   Nothing else needs trusting (not Trusted Publishers).

3. Run `Revifox-1.0.1-x64.msi`. Setup asks for the folder (default `C:\Program Files\Revifox`), a Start menu shortcut (on) and a Desktop shortcut (off), and can start Revifox when it finishes. Windows SmartScreen may still warn about a downloaded copy.

4. Open Revifox. To let it change anything, turn on **Settings > Allow Revifox to make changes** and accept the Windows prompt.

The portable ZIP needs no trust step for scanning and never changes anything.

## Boot history

Windows lets only administrators read its boot-performance log. If Revifox says the watcher could not read it, run the watcher once from PowerShell **run as administrator** (installer only; change the folder if you chose another one):

```powershell
& "C:\Program Files\Revifox\Revifox.Watcher.exe" --installed
```

Then reopen Revifox. This command comes from the code and has not been run on a test PC.

## Choosing the folder

The folder holds a program that runs with administrator rights, so setup accepts only a place that a standard user can neither change nor replace: a local NTFS or ReFS drive, a folder that is new, empty or already Revifox's, with no link or junction on the way, and no parent that others may delete or re-permission. Network paths, your user folder, `Windows`, `ProgramData` and the `Program Files` folder itself are refused. A folder directly on a drive that you create yourself is usually refused, because you own it; let setup create it.

Revifox keeps its data in `C:\ProgramData\Revifox`. Setup refuses to install if that folder, or a folder in it, belongs to an account that is not an administrator. An administrator must then check it and delete or rename it.

## Silent install and uninstall

From PowerShell **run as administrator**. A silent install never starts the app.

```powershell
Start-Process msiexec.exe -ArgumentList '/i Revifox-1.0.1-x64.msi /qn' -Wait
```

```powershell
Start-Process msiexec.exe -ArgumentList '/i Revifox-1.0.1-x64.msi /qn INSTALLFOLDER="D:\Apps\Revifox" STARTMENUSHORTCUT=0 DESKTOPSHORTCUT=1' -Wait
```

To repair an installation (including restoring a deleted `\Revifox\RevifoxWatcher` scheduled task):

```powershell
Start-Process msiexec.exe -ArgumentList '/fa Revifox-1.0.1-x64.msi /qn' -Wait
```

A refused folder ends with exit code 1603 and nothing installed. Add `/l*v setup.log` and look for `Revifox setup:` to see why.

Uninstall from **Settings > Apps**. Changes made by Revifox stay unless you undo them first (or use **Settings > Revert everything**), or uninstall with the revert option:

```powershell
Start-Process msiexec.exe -ArgumentList '/x Revifox-1.0.1-x64.msi /qn REVERT_ALL_ON_UNINSTALL=1' -Wait
```

Scan history under your user folder stays after uninstall.

## When the dates arrive

- The signatures carry an RFC 3161 timestamp (DigiCert), so Windows is expected to keep accepting these files after the certificate expires on **2029-12-02**. This was not tested; to be safe, undo anything you want to reverse before then, or install a newer build.
- After **2028-12-02** a **new** installation can no longer accept the shipped fix list and stays preview-only. PCs that already accepted it keep it.

## Remove the trust again

Undo your changes in Revifox first, uninstall Revifox, then in PowerShell run as administrator:

```powershell
Remove-Item Cert:\LocalMachine\Root\1E71BED34C1AF5543D8AB4A99BA1C9B8D6C0B8CB
```
