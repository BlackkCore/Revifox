# Security policy

## Reporting a vulnerability

Do not report security problems in a public issue. Open the repository's **Security** tab and choose **Report a vulnerability**. Include the Revifox version, your Windows version, what you did and what you expected, and check that the problem still happens on the latest release.

Covered: the app, the part that runs as administrator, the watcher, the installer, the updater, the signed fix list and the release workflows. Problems in Windows or .NET belong to Microsoft.

## How releases are protected

- Releases, checkpoints and the fix list are signed with Revifox's own keys. The installer and updater accept them only after checking the signature chain, and refuse older, revoked or altered files.
- The part that runs as administrator runs only from verified installed files, and changes only what you approved from the signed fix list.
- Signing keys are secrets of protected GitHub environments, usable only by workflows on `main`. They are never in the repository or its build artifacts.

## First trust

A new user's trust starts at this project's [GitHub releases](https://github.com/BlackkCore/Revifox/releases) over TLS: they download `Revifox-Setup-x64.exe` there. The setup carries the installer and its signed release, and nobody is asked to compare a hash first; the file's SHA-256 is shown on the release page for those who want to. There is no second, independent channel, so a taken-over project account can mislead a first installation.

The setup only copies its files into a new administrator-only folder and runs the installer there. The installer checks the signature chain, the approved installer hash, revocations and the PC's floors, whatever the setup did. Removal from Windows Settings needs no current checkpoint: it deletes only an installation whose manifest still carries the release signature, and it keeps the floors, revocations and recovery records.

After the first installation a PC pins the release and catalog root keys, refuses older or revoked releases (this survives uninstall), refuses other keys until an administrator runs `recover`, and runs privileged code only from verified files.

`recover`, used after a key replacement, trusts new keys the way a first installation does. Do not run it because a message or an advisory says so; confirm the replacement with the project owner some other way first.

## Limits

- Windows shows Unknown Publisher: there is no certificate from a public authority.
- Because the signing keys are stored with GitHub, someone who controls the project account or a signing job could sign a release that installed copies accept. Two keys are used by scheduled renewals without a manual approval.
- A compromised administrator account or Windows itself is outside what Revifox can defend against.
