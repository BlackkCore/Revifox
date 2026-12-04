# Security policy

## Reporting a vulnerability

Please do not report security problems in a public issue. Use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include the Revifox version, your Windows version, what you did and what you expected. Check first that the problem still happens on the latest release.

## What is covered

Revifox's own code and packaging: the app, the part that runs as administrator, the background watcher, the installer, the in-app updater and the signed fix list. Problems in Windows or .NET belong to Microsoft.

## How Revifox protects you

- Release files are signed with the certificate "Revifox Private Release", SHA-256 `19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C`. Do not trust a Revifox file signed with anything else.
- The signing key is a secret of a protected GitHub `release` environment, which needs an approval before it is used.
- The in-app updater installs nothing without your approval, and only an installer that matches `SHA256SUMS.txt`, carries that signature and has the expected product identity and a newer version.
- The part that runs as administrator checks its own signature and runs only changes from the signed fix list that you have previewed and approved.
- The installer accepts only a folder that ordinary programs cannot change.

## Known limitations

- The certificate is self-signed. Windows does not trust it until you import it, and doing so means your PC accepts anything signed with its private key. Read the [install guide](docs/INSTALL.md) first.
- More detail, including the remaining risks, is in the [threat model](docs/security/threat-model.md).
