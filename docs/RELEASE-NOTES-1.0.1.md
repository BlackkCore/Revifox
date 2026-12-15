# Revifox v1.0.1 — Security, Stability & Codebase Optimization

Revifox 1.0.1 is a maintenance release for Windows 11 x64. It has the same screens and features as 1.0.0.

Download `Revifox-1.0.1-win-x64.zip`, extract it and run `Revifox.App.exe`. If you already use 1.0.0, you can update from **Settings > Updates**. Your settings and Undo & Proof history are kept.

## Security

- The Undo history folder is admin-only. A history that other accounts could have modified is set aside instead of being trusted, and Undo refuses entries Revifox could not have written.
- Elevated WinGet operations run only a WinGet executable from a trusted location, with no PATH fallback.
- Temporary file cleanup does not follow junctions or reparse points and skips files newer than 24 hours.
- The O&O ShutUp10++ signature check now requires the O&O publisher.
- Web links are now opened through a path intended to run without administrator rights.

## Undo and recovery

- Undo All handles partial failures and continues when one item fails.
- A later apply no longer overwrites the original value saved for Undo.
- Services that were set to Automatic (Delayed Start) are restored as delayed, including services changed by 1.0.0.

## Windows Update, WinGet and DNS

- Update profiles report what was actually changed, and scheduled tasks are found in their current folders.
- WinGet exit codes are interpreted from a single table, so already installed, unavailable and restart-required results are reported separately.
- DNS changes work on non-English Windows, for both IPv4 and IPv6, and Undo restores the previous servers.

## Updater

- Updates downloaded by 1.0.1 or later are staged in an admin-only folder.
- SHA-256 and ECDSA P-256 verification still use the same trusted key as 1.0.0.

## Stability and codebase

- Only one operation that changes Windows can run at a time, across all screens.
- The version shown in the app comes from the build.
- Removed obsolete internal architecture that the app no longer used, including the old engine host, IPC layer, watcher, CLI and installer tooling.

## Persian localization

- Engine messages, startup notices and new Undo & Proof entries follow the app language.

## Notes

- A 1.0.0 history file that is not owned by Administrators is not imported. Revifox leaves it in place or sets it aside and tells you where it is.
- Entries already saved in Undo history keep the language they were recorded in. Some output from Windows tools is shown as the tool wrote it.
- Opening links without elevation with UAC enabled, and WinGet inside a Remote Desktop session, have not been verified on a live system.

## Verify your download

`SHA256SUMS.txt`, GPG signatures (`.sig`) and the updater signature (`.sig256`) are attached. See [Verification & Release](https://github.com/BlackkCore/Revifox/blob/main/docs/RELEASE-AND-VERIFY.md).

GPG fingerprint: `0B96062F669784D5B20D12966F36F847279C207D`

Revifox does not use a commercial Authenticode certificate, so Windows may show an Unknown Publisher or SmartScreen warning.
