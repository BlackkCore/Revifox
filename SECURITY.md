# Security Policy

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Use the repository's **Security** tab and select **Report a vulnerability** (GitHub Private Vulnerability Reporting).

Include:

- Revifox version (for example, `v1.0.1`)
- Windows 11 build number
- Steps to reproduce and expected vs. actual behavior
- Relevant logs or crash details (with personal information removed)

Scope includes the desktop application (`Revifox.App`), core engine, updater, packaging scripts, and release workflows. Vulnerabilities in Windows, .NET, or third-party applications installed via WinGet should be reported to their respective vendors.

## Release Signing and Verification

Official Revifox releases are built and signed in GitHub Actions using a protected GitHub Environment named `release`:

1. **SHA-256 checksums (`SHA256SUMS.txt`):** Generated for `Revifox-<version>-win-x64.zip`.
2. **GPG signatures (`.sig`) and public key (`Revifox-public-key.asc`):** Both `Revifox-<version>-win-x64.zip` and `SHA256SUMS.txt` are detached-signed with the project's release GPG key (`GPG_PRIVATE_KEY` + `GPG_PASSPHRASE`) and verified against `Revifox-public-key.asc` before publication.
3. **In-app updater signature (`.sig256`):** `Revifox-<version>-win-x64.zip` is also signed with an ECDSA P-256 key (`UPDATE_SIGNING_KEY`). The corresponding public key is pinned in `src/Revifox.Updater/UpdateSignatureKey.cs`. Before extracting any downloaded update, `PortableReleaseUpdater` verifies both `SHA256SUMS.txt` and the `.sig256` ECDSA P-256 signature and aborts on any mismatch or missing signature.
4. **Secret isolation:** Private signing keys and passphrases exist only as GitHub Environment Secrets in the `release` environment, are never committed to the repository or printed in logs, and are accessible only from gated workflows running on `refs/heads/main`.

## Security Boundaries and Limitations

- **No Authenticode certificate:** Revifox is not signed with a commercial Authenticode code-signing certificate. Release signatures (`.sig`, `.sig256`, `SHA256SUMS.txt`) verify archive authenticity and integrity, **not** Windows publisher identity. Windows SmartScreen or Smart App Control may still display **Unknown Publisher** warnings. Do not disable Windows security protections to run Revifox.
- **Administrator privileges:** Revifox runs elevated to inspect and apply Windows settings you explicitly select. A compromised administrator account or compromised Windows OS is outside Revifox's threat model.
- **Protected Windows components:** Revifox does not disable Windows Defender, SmartScreen, Windows Firewall, UAC, VBS/HVCI, or BitLocker automatically, and protects essential system AppX packages from removal.
- **First-trust channel:** Official downloads come exclusively from [GitHub Releases](https://github.com/BlackkCore/Revifox/releases) over HTTPS. Verify the GPG key fingerprint before trusting downloaded binaries.
