<#
.SYNOPSIS
  Authenticode-signs, then checks each signature. -Stage signs every .exe and .dll under a package folder that has no signature yet (ours and
  third-party; Microsoft's stay as they are): the elevated host loads these, and Smart App Control checks DLLs too. -Files signs exactly the files given.
.DESCRIPTION
  -CertThumbprint: a certificate already in the personal store (token or cloud HSM included); RFC 3161 SHA-256 timestamped, and must verify as trusted here.
  -PfxPath: a private release certificate (new-private-signing-cert.ps1; password in <PfxPath>.password or REVIFOX_PFX_PASSWORD).
    Signs in-process via Windows mssign32.dll with EphemeralKeySet so the PFX password NEVER appears in any child process command line or log (L7)
    and the host certificate stores are NEVER modified. Pass -EnableTimestamp to attach an RFC 3161 SHA-256 timestamp (M2); omit -EnableTimestamp
    for strictly offline private signing with no external network requests.
#>
param(
    [string]$CertThumbprint,
    [string]$PfxPath,
    [string[]]$Files,
    [string]$Stage,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$EnableTimestamp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([bool]$CertThumbprint -eq [bool]$PfxPath) { throw 'Pass exactly one of -CertThumbprint or -PfxPath.' }

if ($Stage) {
    $Files = @(Get-ChildItem -LiteralPath $Stage -Recurse -File | Where-Object { $_.Extension -in '.exe', '.dll' -and (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status -eq 'NotSigned' } | ForEach-Object FullName)
}
if (-not $Files) { throw 'Nothing to sign.' }

if ($PfxPath) {
    $resolvedPfx = (Resolve-Path -LiteralPath $PfxPath).Path
    $passwordFile = "$resolvedPfx.password"
    if ($env:REVIFOX_PFX_PASSWORD) {
        $password = $env:REVIFOX_PFX_PASSWORD.Trim()
    } elseif (Test-Path -LiteralPath $passwordFile -PathType Leaf) {
        $password = (Get-Content -Raw -LiteralPath $passwordFile).Trim()
    } else {
        throw "PFX password not found: set REVIFOX_PFX_PASSWORD or provide $passwordFile."
    }

    if (-not ('RevifoxInProcessSigner' -as [type])) {
        $signerSource = @'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class RevifoxInProcessSigner
{
    private const uint SIGNER_SUBJECT_FILE = 1;
    private const uint SIGNER_CERT_STORE = 2;
    private const uint SIGNER_CERT_POLICY_CHAIN = 2;
    private const uint SIGNER_NO_ATTR = 0;
    private const uint CALG_SHA_256 = 0x0000800C;
    private const uint SIGNER_TIMESTAMP_RFC3161 = 2;
    private const string OID_NIST_SHA256 = "2.16.840.1.101.3.4.2.1";

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_FILE_INFO
    {
        public uint cbSize;
        public IntPtr pwszFileName;
        public IntPtr hFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_SUBJECT_INFO
    {
        public uint cbSize;
        public IntPtr pdwIndex;
        public uint dwSubjectChoice;
        public IntPtr pSignerFileInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_CERT_STORE_INFO
    {
        public uint cbSize;
        public IntPtr pSigningCert;
        public uint dwCertPolicy;
        public IntPtr hCertStore;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_CERT
    {
        public uint cbSize;
        public uint dwCertChoice;
        public IntPtr pCertStoreInfo;
        public IntPtr hwnd;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_SIGNATURE_INFO
    {
        public uint cbSize;
        public uint algidHash;
        public uint dwAttrChoice;
        public IntPtr pAttrAuthcode;
        public IntPtr psAuthenticated;
        public IntPtr psUnauthenticated;
    }

    [DllImport("mssign32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SignerSignEx2(
        uint dwFlags,
        IntPtr pSubjectInfo,
        IntPtr pSignerCert,
        IntPtr pSignatureInfo,
        IntPtr pProviderInfo,
        uint dwTimestampFlags,
        [MarshalAs(UnmanagedType.LPStr)] string pszTimestampAlgorithmOid,
        [MarshalAs(UnmanagedType.LPWStr)] string pwszHttpTimeStamp,
        IntPtr psRequest,
        IntPtr pSipData,
        out IntPtr ppSignerContext,
        IntPtr pCryptoPolicy,
        IntPtr pSignInfo,
        IntPtr pReserved);

    [DllImport("mssign32.dll", SetLastError = true)]
    private static extern int SignerFreeSignerContext(IntPtr pSignerContext);

    public static string SignFilesWithPfx(string pfxPath, string password, string[] files, string timestampUrl)
    {
        // EphemeralKeySet keeps the private key in memory only — never written to disk or host certificate stores (L7).
        // The loader expression is chosen per PowerShell edition below: X509CertificateLoader on PowerShell 7 (.NET 9+, where the
        // constructor is SYSLIB0057-obsolete) and the X509Certificate2 constructor on Windows PowerShell 5.1 (.NET Framework).
        using (var cert = __REVIFOX_LOAD_PFX__)
        {
            if (!cert.HasPrivateKey)
                throw new InvalidOperationException("PFX does not contain a private key.");

            uint tsFlags = string.IsNullOrWhiteSpace(timestampUrl) ? 0u : SIGNER_TIMESTAMP_RFC3161;
            string tsOid = string.IsNullOrWhiteSpace(timestampUrl) ? null : OID_NIST_SHA256;
            string tsUrl = string.IsNullOrWhiteSpace(timestampUrl) ? null : timestampUrl;

            foreach (var file in files)
            {
                SignOne(cert, file, tsFlags, tsOid, tsUrl);
            }
            return cert.Thumbprint;
        }
    }

    private static void SignOne(X509Certificate2 cert, string filePath, uint tsFlags, string tsOid, string tsUrl)
    {
        IntPtr pFileName = IntPtr.Zero;
        IntPtr pFileInfo = IntPtr.Zero;
        IntPtr pIndex = IntPtr.Zero;
        IntPtr pSubject = IntPtr.Zero;
        IntPtr pStoreInfo = IntPtr.Zero;
        IntPtr pCert = IntPtr.Zero;
        IntPtr pSigInfo = IntPtr.Zero;
        IntPtr pContext = IntPtr.Zero;
        try
        {
            pFileName = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new SIGNER_FILE_INFO
            {
                cbSize = (uint)Marshal.SizeOf(typeof(SIGNER_FILE_INFO)),
                pwszFileName = pFileName,
                hFile = IntPtr.Zero
            };
            pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(SIGNER_FILE_INFO)));
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);

            pIndex = Marshal.AllocCoTaskMem(sizeof(uint));
            Marshal.WriteInt32(pIndex, 0);

            var subject = new SIGNER_SUBJECT_INFO
            {
                cbSize = (uint)Marshal.SizeOf(typeof(SIGNER_SUBJECT_INFO)),
                pdwIndex = pIndex,
                dwSubjectChoice = SIGNER_SUBJECT_FILE,
                pSignerFileInfo = pFileInfo
            };
            pSubject = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(SIGNER_SUBJECT_INFO)));
            Marshal.StructureToPtr(subject, pSubject, false);

            var storeInfo = new SIGNER_CERT_STORE_INFO
            {
                cbSize = (uint)Marshal.SizeOf(typeof(SIGNER_CERT_STORE_INFO)),
                pSigningCert = cert.Handle,
                dwCertPolicy = SIGNER_CERT_POLICY_CHAIN,
                hCertStore = IntPtr.Zero
            };
            pStoreInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(SIGNER_CERT_STORE_INFO)));
            Marshal.StructureToPtr(storeInfo, pStoreInfo, false);

            var signerCert = new SIGNER_CERT
            {
                cbSize = (uint)Marshal.SizeOf(typeof(SIGNER_CERT)),
                dwCertChoice = SIGNER_CERT_STORE,
                pCertStoreInfo = pStoreInfo,
                hwnd = IntPtr.Zero
            };
            pCert = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(SIGNER_CERT)));
            Marshal.StructureToPtr(signerCert, pCert, false);

            var sigInfo = new SIGNER_SIGNATURE_INFO
            {
                cbSize = (uint)Marshal.SizeOf(typeof(SIGNER_SIGNATURE_INFO)),
                algidHash = CALG_SHA_256,
                dwAttrChoice = SIGNER_NO_ATTR,
                pAttrAuthcode = IntPtr.Zero,
                psAuthenticated = IntPtr.Zero,
                psUnauthenticated = IntPtr.Zero
            };
            pSigInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(SIGNER_SIGNATURE_INFO)));
            Marshal.StructureToPtr(sigInfo, pSigInfo, false);

            int hr = SignerSignEx2(0, pSubject, pCert, pSigInfo, IntPtr.Zero, tsFlags, tsOid, tsUrl, IntPtr.Zero, IntPtr.Zero, out pContext, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (hr != 0)
            {
                throw new InvalidOperationException(string.Format("SignerSignEx2 failed for '{0}' with HRESULT 0x{1:X8}.", filePath, hr));
            }
        }
        finally
        {
            if (pContext != IntPtr.Zero) SignerFreeSignerContext(pContext);
            if (pSigInfo != IntPtr.Zero) Marshal.FreeCoTaskMem(pSigInfo);
            if (pCert != IntPtr.Zero) Marshal.FreeCoTaskMem(pCert);
            if (pStoreInfo != IntPtr.Zero) Marshal.FreeCoTaskMem(pStoreInfo);
            if (pSubject != IntPtr.Zero) Marshal.FreeCoTaskMem(pSubject);
            if (pIndex != IntPtr.Zero) Marshal.FreeCoTaskMem(pIndex);
            if (pFileInfo != IntPtr.Zero) Marshal.FreeCoTaskMem(pFileInfo);
            if (pFileName != IntPtr.Zero) Marshal.FreeCoTaskMem(pFileName);
        }
    }
}
'@
        $loadPfx = if ($PSVersionTable.PSEdition -eq 'Core') {
            'X509CertificateLoader.LoadPkcs12FromFile(pfxPath, password, X509KeyStorageFlags.EphemeralKeySet)'
        } else {
            'new X509Certificate2(pfxPath, password, X509KeyStorageFlags.EphemeralKeySet)'
        }
        Add-Type -TypeDefinition $signerSource.Replace('__REVIFOX_LOAD_PFX__', $loadPfx)
    }

    $ts = if ($EnableTimestamp) { $TimestampUrl } else { $null }
    $expected = [RevifoxInProcessSigner]::SignFilesWithPfx($resolvedPfx, $password, $Files, $ts)
    $password = $null

    foreach ($file in $Files) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        # UnknownError is what an intact signature from an untrusted self-signed root reports; altered files report HashMismatch.
        if ($signature.Status -notin 'Valid', 'UnknownError' -or -not $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $expected) {
            throw "Signature check failed for ${file}: $($signature.Status)."
        }
        if ($EnableTimestamp -and -not $signature.TimeStamperCertificate) {
            throw "RFC 3161 timestamp check failed for ${file}: no TimeStamperCertificate present."
        }
    }
    return
}

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'signtool.exe not found in Windows Kits.' }

# One signtool call, so a token asks for its PIN once.
& $signtool sign /sha1 $CertThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $Files
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed (exit $LASTEXITCODE)." }
& $signtool verify /pa /q $Files
if ($LASTEXITCODE -ne 0) { throw "A signature did not verify (exit $LASTEXITCODE)." }
foreach ($file in $Files) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if (-not $signature.TimeStamperCertificate) {
        throw "RFC 3161 timestamp check failed for ${file}: no TimeStamperCertificate present."
    }
}
