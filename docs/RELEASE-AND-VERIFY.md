# Release Verification & Release Process

## Verifying a Downloaded Release

Every official Revifox release on [GitHub Releases](https://github.com/BlackkCore/Revifox/releases) includes six files:

| File | Purpose |
|---|---|
| `Revifox-<version>-win-x64.zip` | Portable Windows 11 x64 application archive |
| `Revifox-<version>-win-x64.zip.sig` | Detached ASCII-armored GPG signature of the ZIP |
| `Revifox-<version>-win-x64.zip.sig256` | Base64-encoded ECDSA P-256 SHA-256 signature verified by Revifox's built-in updater |
| `SHA256SUMS.txt` | SHA-256 checksum for the portable ZIP |
| `SHA256SUMS.txt.sig` | Detached ASCII-armored GPG signature of `SHA256SUMS.txt` |
| `Revifox-public-key.asc` | Official GPG public verification key |

### 1. Verify SHA-256 Checksum (PowerShell)

```powershell
Get-FileHash .\Revifox-1.0.1-win-x64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Confirm the printed hash matches `SHA256SUMS.txt` exactly.

### 2. Verify GPG Signatures

```powershell
# Import the official public key and inspect its fingerprint
gpg --import Revifox-public-key.asc
gpg --fingerprint

# Verify the checksum manifest and portable ZIP
gpg --verify SHA256SUMS.txt.sig SHA256SUMS.txt
gpg --verify Revifox-1.0.1-win-x64.zip.sig Revifox-1.0.1-win-x64.zip
```

Both commands must report `Good signature`.

### 3. Verify the ECDSA P-256 Updater Signature (Optional Manual Check)

Revifox's built-in updater (`PortableReleaseUpdater`) verifies `.sig256` automatically using the public key pinned in `src/Revifox.Updater/UpdateSignatureKey.cs`. You can also verify it manually with OpenSSL:

```bash
openssl base64 -d -in Revifox-1.0.1-win-x64.zip.sig256 -out update.sig.der
openssl dgst -sha256 -verify revifox-update-public.pem -signature update.sig.der Revifox-1.0.1-win-x64.zip
```

### SmartScreen & Unknown Publisher Notice

Release signatures (`.sig`, `.sig256`, and `SHA256SUMS.txt`) prove that the archive was built and signed by the Revifox release pipeline and was not tampered with in transit. They are **not** a paid Windows Authenticode certificate and **do not** remove Windows SmartScreen or **Unknown Publisher** warnings.

---

## Maintainer Release Process

Official releases are built and signed by `.github/workflows/release.yml` on `refs/heads/main` using a protected GitHub Environment named **`release`**.

### Required GitHub Environment Configuration

1. In GitHub repository **Settings > Environments**, create an environment named **`release`** (recommended: restrict deployment branches to `main` and require maintainer approval).
2. Add these **Environment Secrets** to **`release`**:
   - `GPG_PRIVATE_KEY` — ASCII-armored GPG private signing key (`gpg --armor --export-secret-keys <FPR>`)
   - `GPG_PASSPHRASE` — Passphrase protecting `GPG_PRIVATE_KEY`
   - `UPDATE_SIGNING_KEY` — ECDSA P-256 private key PEM (`revifox-update-signing.pem`) used to produce `.sig256`
3. Add these **Repository or Environment Variables**:
   - `SIGNING_ENABLED` = `true`
   - `REVIFOX_GPG_FINGERPRINT` = full 40-character uppercase GPG key fingerprint (no spaces)
4. Paste the matching ECDSA P-256 public key PEM into `UpdateSignatureKey.PublicKeyPem` in `src/Revifox.Updater/UpdateSignatureKey.cs`.

### Generating Signing Keys Locally (One-Time Setup)

**GPG release key:**

```bash
gpg --full-generate-key
# Select RSA and RSA (4096 bits) or ECC (sign and encrypt), set a strong passphrase.
gpg --list-secret-keys --keyid-format LONG
gpg --armor --export-secret-keys <FINGERPRINT> > revifox-gpg-private.asc
```

**ECDSA P-256 updater key:**

```bash
openssl ecparam -name prime256v1 -genkey -noout -out revifox-update-signing.pem
openssl ec -in revifox-update-signing.pem -pubout -out revifox-update-public.pem
```

Never commit `revifox-gpg-private.asc`, `revifox-update-signing.pem`, or passphrases to the repository. Store backups offline securely and delete temporary local key files after uploading them to GitHub Environment Secrets.

### Workflow Execution Guarantees

`.github/workflows/release.yml` enforces all of the following before creating a draft GitHub Release:

1. Clean restore (`--locked-mode`), Release build (`-warnaserror`), and automated test suite.
2. Portable ZIP build via `tools/packaging/build-portable.ps1` (fails if any `.exe` installer or `.pdb` symbol file is present).
3. Fails closed if any required secret or `REVIFOX_GPG_FINGERPRINT` is missing.
4. Verifies `UPDATE_SIGNING_KEY` derives the exact public key embedded in `src/Revifox.Updater/UpdateSignatureKey.cs`, signs `.zip` -> `.zip.sig256`, and verifies with `openssl dgst -sha256 -verify`.
5. Verifies imported `GPG_PRIVATE_KEY` matches `REVIFOX_GPG_FINGERPRINT`, exports `Revifox-public-key.asc`, signs `.zip` and `SHA256SUMS.txt`, and verifies both `.sig` files in a clean temporary GPG keyring.
6. Publishes a draft release containing only the six approved release assets.
