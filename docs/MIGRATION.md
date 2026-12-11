# Moving from Revifox 1.0.x to 1.1.0

**1.1.0 needs a clean installation.** It cannot upgrade 1.0.x in place, and 1.0.x cannot update itself to it: it keeps saying you are up to date. 1.1.0 uses new signing keys and does not accept the fix list that 1.0.x stored.

Follow the steps in order.

1. **Undo your changes while 1.0.x is still installed.** Open **Settings > Revert everything** and approve it. Repeat until nothing is left.
2. **Check that nothing is unresolved.** If anything failed, was skipped, or still waits for your decision, **stop here**. Keep 1.0.x installed and do not delete anything: only that installation is known to be able to restore those changes. [Report the problem](../SECURITY.md) privately if it cannot be resolved.
3. Uninstall 1.0.x from **Settings > Apps**.
4. Remove the old stored fix list (PowerShell as administrator):

   ```powershell
   Remove-Item -LiteralPath "$env:ProgramData\Revifox\engine\catalog" -Recurse
   ```

   If it says the path does not exist, there is nothing to remove. **Remove only this `catalog` folder.** The rest of `C:\ProgramData\Revifox` holds your change history and the data needed to restore earlier changes.

   If you skipped this, Revifox says the stored fix list failed its check and changes nothing: do this step, then open Revifox again.
5. If you imported the 1.0.1 certificate and no longer need it, remove it (PowerShell as administrator):

   ```powershell
   Remove-Item Cert:\LocalMachine\Root\1E71BED34C1AF5543D8AB4A99BA1C9B8D6C0B8CB
   ```

6. [Install 1.1.0](INSTALL.md) with `Revifox-Setup-x64.exe`.

If you uninstalled 1.0.x while changes were still applied, install the same 1.0.x version again from the installer you kept and start from step 1.

Tested: removing only the stored fix list lets 1.1.0 load its own (automated test). Uninstalling an unchanged 1.0.1 and installing 1.1.0 was tried in Windows Sandbox. **Not tested:** these steps as a whole, with changes applied, or with the published 1.0.x installers.
