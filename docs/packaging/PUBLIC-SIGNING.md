# Public Code Signing Readiness & Certificate Rotation (E1 / M2)

Revifox ships with a private self-signed release certificate so the full Windows Authenticode, Smart App Control, and engine-to-UI publisher-pinning paths could be exercised end to end without external credentials. This document evaluates public code-signing options for **Revifox (BlackCore / Zekky)**, documents the certificate-pinning and rotation design already built into the app, and lists the exact owner-only actions required before moving to a publicly trusted certificate.

> **No external accounts, purchases, or submissions were performed automatically.** Everything below that can be engineered locally is already implemented in the repository.

---

## 1. Provider Evaluation

| Provider / Program | Eligibility for Revifox (GPL-3.0-only, individual/OSS maintainer) | Signing Mechanism & Timestamping | SmartScreen Reputation | Cost & Trade-offs |
|---|---|---|---|---|
| **SignPath Foundation** (Open-Source Free Program) | **Strongest OSS match** once the public GitHub repository is published under GPL-3.0-only with reproducible CI builds and a clear maintainer identity. | Cloud HSM signing triggered from CI with mandatory approval policies; RFC 3161 SHA-256 timestamping included; private key never leaves HSM. | Immediate public CA trust (DigiCert / SignPath CA); reputation builds quickly across releases. | **Free** for approved OSS projects. Requires public repo, reproducible build pipeline, and SignPath Foundation application & review. |
| **Microsoft Azure Trusted Signing** | Available to registered **organizations** (3+ years verifiable history) and **individual developers** in supported regions via Azure identity verification. | Short-lived (3-day) publicly trusted Authenticode certificates issued per signing run from Azure HSM + mandatory Microsoft RFC 3161 timestamp (`http://timestamp.acs.microsoft.com`). | **Strongest Windows SmartScreen integration** (Microsoft-operated root & reputation). | ~\$9.99/month (Basic tier). **Important pinning note:** Because Azure Trusted Signing rotates leaf certificates every 3 days, pinning individual leaf SHA-256 thumbprints will break between builds. Before adopting Azure Trusted Signing, Revifox's publisher check must pin the **EKU + Subject DN + Microsoft Trusted Signing Intermediate/Root chain** rather than leaf thumbprints alone. |
| **Traditional OV/EV Code Signing on USB HSM** (DigiCert, Sectigo, SSL.com, Certum Open Source) | Open to individuals (Certum Open Source / SimplySign) or registered entities (OV/EV). | FIPS 140-2 Level 2 hardware token or cloud HSM; works directly with `tools/packaging/sign-files.ps1 -CertThumbprint` + RFC 3161 SHA-256 timestamping (`http://timestamp.digicert.com`). | Certum OSS / OV builds SmartScreen reputation over installs; EV builds fastest. | Certum Open Source is low-cost (~€30–€60/yr); commercial OV/EV is \$200–\$600/yr. Leaf thumbprint stays stable for 1–3 years — works **out of the box** with Revifox's existing multi-thumbprint pinning. |

### Recommended Path
1. **Primary recommendation (zero ongoing cost, fits existing pinning):** Apply to **SignPath Foundation** once the public GitHub repository is live, or obtain a **Certum Open Source** certificate (works immediately with `sign-files.ps1 -CertThumbprint`).
2. **Alternative (best SmartScreen experience, low monthly cost):** **Azure Trusted Signing**, paired with extending `WinVerifyTrustSignatureVerifier` and `PinnedAuthenticodeVerifier` to verify the expected Subject DN + Microsoft Trusted Signing root/intermediate chain in addition to `ProductionPublisherThumbprints`.

---

## 2. How Revifox 1.0.1 Handles Expiration, Timestamping, and Rotation

### 2.1 RFC 3161 Timestamping (M2)
- `tools/packaging/sign-files.ps1` always attaches an RFC 3161 SHA-256 timestamp when signing with `-CertThumbprint` (default TSA: `http://timestamp.digicert.com`) and verifies `$signature.TimeStamperCertificate -ne $null`.
- For private PFX builds (`-PfxPath`), `sign-files.ps1` now signs **in-process via `mssign32.dll` (`SignerSignEx2`) with `X509KeyStorageFlags.EphemeralKeySet`** — the PFX password never appears in any child process command line or log (L7) and host certificate stores are never modified. Passing `-EnableTimestamp` attaches an RFC 3161 SHA-256 timestamp and verifies it.
- `WinVerifyTrustSignatureVerifier.Inspect` extracts both the signer's `NotAfter` date (`SignerNotAfterUtc`) and the embedded RFC 3161 / countersignature timestamp (`TimestampUtc`, `IsTimestamped`) so signature health can be audited cleanly.
- Under Windows Authenticode (`WinVerifyTrust` with `WTD_LIFETIME_SIGNING_FLAG` NOT set), a validly **timestamped** binary continues to verify after its signing certificate expires, provided the certificate was valid at the timestamp time and not revoked. Users therefore **do not lose access to Undo** when the signing certificate expires.

### 2.2 Dual-Thumbprint Certificate Rotation (No Lockout on Renewal)
Both of Revifox's publisher pin sets support **multiple simultaneously trusted SHA-256 thumbprints**:
- Engine host & IPC caller verification: `src/Revifox.Engine.Host/EngineHostTrustConfig.cs` (`ProductionPublisherThumbprints`)
- App update verifier (E7): `src/Revifox.App/Shell/Branding.cs` (`ProductionPublisherThumbprints`)
- A unit test enforces that both arrays remain identical so the UI and Engine can never drift apart.

**Zero-downtime rotation sequence:**
1. **Bridge release (`N`)**: Add the **new** certificate's SHA-256 thumbprint alongside the **old** certificate's thumbprint in both `EngineHostTrustConfig.ProductionPublisherThumbprints` and `Branding.ProductionPublisherThumbprints`. Sign release `N` with either certificate (typically the old certificate first, then sign `N+1` with the new certificate).
2. Because release `N` trusts both thumbprints, the built-in GitHub Release updater (E7) seamlessly verifies and installs `N+1` signed with the new certificate, and all existing journals remain 100% Undo-compatible.
3. **Retire old certificate (`N+2`)**: Once users have upgraded past the bridge release (or if the old certificate is expired/revoked), remove the old thumbprint from `ProductionPublisherThumbprints`.

### 2.3 Independent Catalog Trust (Ed25519 Root + Short-Lived Leaf)
- Optimization catalog signing is intentionally decoupled from the Windows Authenticode code-signing certificate:
  - Offline Ed25519 **root key** pinned in `EngineHostTrustConfig.ProductionRootPublicKeyHex`.
  - Short-lived Ed25519 **leaf keys** delegated by the root (`root.cert.json`), rotated without changing the pinned root.
  - Because `Revifox.Engine.Host` now supports atomic signed catalog upgrades (`--catalog-sync`, E5) while keeping `last-good` and journal original-state snapshots intact, catalog expiration or leaf rotation never breaks Undo for previously applied changes.

---

## Where the private key is

Releases are built by `.github/workflows/release.yml`. The PFX and its password are secrets of the `release` environment, which needs a reviewer's approval and accepts only `main`. Treat access to this repository as access to the key; if it leaks, replace the certificate (a self-signed one cannot be revoked).

---

## 3. Remaining Owner Actions (Not Automated)
1. Keep the GitHub repository public (also needed for the updater and, if opted for, SignPath Foundation).
2. Choose and procure the public code-signing certificate (SignPath Foundation, Certum Open Source, or Azure Trusted Signing).
3. Add the new certificate's SHA-256 thumbprint to `EngineHostTrustConfig.ProductionPublisherThumbprints` and `Branding.ProductionPublisherThumbprints` (keeping the existing thumbprint during the bridge release if upgrading privately signed installs).
4. Re-build and sign using `tools/packaging/build-release.ps1 -CertThumbprint <THUMBPRINT>` (or `-PfxPath <PATH> -EnableTimestamp`).
