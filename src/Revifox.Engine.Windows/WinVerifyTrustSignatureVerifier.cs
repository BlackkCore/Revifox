using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Revifox.Ipc.Server;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

public enum BinarySignatureStatus
{
    ValidAndPinned,
    MissingOrInvalidPath,
    ReparsePointRefused,
    NoPinnedThumbprintsConfigured,
    UntrustedOrInvalidSignature,
    PublisherPinMismatch,
}

public sealed record BinarySignatureReport(
    BinarySignatureStatus Status,
    int WinVerifyTrustCode,
    string? SignerSha256Thumbprint,
    string? SignerSubject,
    DateTimeOffset? TimestampUtc = null,
    DateTimeOffset? SignerNotAfterUtc = null)
{
    public bool IsTrusted => Status == BinarySignatureStatus.ValidAndPinned;
    public bool IsTimestamped => TimestampUtc.HasValue;
}

/// <summary>
/// Production Authenticode + pinned publisher certificate verifier (threats T1, T3, T11; M4 IPC residual d).
/// Runs Windows <c>WinVerifyTrust</c> (<c>WINTRUST_ACTION_GENERIC_VERIFY_V2</c>) and checks that the embedded
/// Authenticode signer certificate's SHA-256 thumbprint matches one of the configured pinned thumbprints.
/// Fails closed whenever <see cref="PinnedSha256Thumbprints"/> is empty (e.g. before owner decision D4 is completed).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WinVerifyTrustSignatureVerifier : ISignatureVerifier
{
    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00000004;
    private const uint WtdRevocationCheckChainExcludeRoot = 0x00000080;

    private readonly IReadOnlyList<string> _pinnedThumbprints;
    private readonly bool _cacheOnlyRevocation;

    public WinVerifyTrustSignatureVerifier(IEnumerable<string>? pinnedSha256Thumbprints, bool cacheOnlyRevocation = true)
    {
        _pinnedThumbprints = (pinnedSha256Thumbprints ?? [])
            .Select(NormalizeThumbprint)
            .Where(static t => t is not null)
            .Cast<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        _cacheOnlyRevocation = cacheOnlyRevocation;
    }

    public IReadOnlyList<string> PinnedSha256Thumbprints => _pinnedThumbprints;

    public bool IsSignedByUs(string imagePath) => Verify(imagePath).IsTrusted;

    public BinarySignatureReport Verify(string imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)
            || !Path.IsPathFullyQualified(imagePath)
            || imagePath.StartsWith(@"\\", StringComparison.Ordinal)
            || !File.Exists(imagePath))
        {
            return new BinarySignatureReport(BinarySignatureStatus.MissingOrInvalidPath, -1, null, null);
        }

        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(imagePath).IsCompliant)
            return new BinarySignatureReport(BinarySignatureStatus.ReparsePointRefused, -1, null, null);

        if (_pinnedThumbprints.Count == 0)
            return new BinarySignatureReport(BinarySignatureStatus.NoPinnedThumbprintsConfigured, -1, null, null);

        var trustCode = RunWinVerifyTrust(imagePath, _cacheOnlyRevocation);
        if (trustCode != 0)
            return new BinarySignatureReport(BinarySignatureStatus.UntrustedOrInvalidSignature, trustCode, null, null);

        var signer = TryExtractSignerCertificate(imagePath);
        if (signer is null)
            return new BinarySignatureReport(BinarySignatureStatus.UntrustedOrInvalidSignature, trustCode, null, null);

        using (signer)
        {
            var thumbprint = signer.GetCertHashString(HashAlgorithmName.SHA256);
            var timestampUtc = TryExtractTimestampUtc(imagePath);
            var notAfterUtc = new DateTimeOffset(signer.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var matched = false;
            var actualBytes = Encoding.ASCII.GetBytes(thumbprint.ToUpperInvariant());
            foreach (var pin in _pinnedThumbprints)
            {
                var pinBytes = Encoding.ASCII.GetBytes(pin);
                if (actualBytes.Length == pinBytes.Length && CryptographicOperations.FixedTimeEquals(actualBytes, pinBytes))
                {
                    matched = true;
                    break;
                }
            }

            return matched
                ? new BinarySignatureReport(BinarySignatureStatus.ValidAndPinned, 0, thumbprint, signer.Subject, timestampUtc, notAfterUtc)
                : new BinarySignatureReport(BinarySignatureStatus.PublisherPinMismatch, 0, thumbprint, signer.Subject, timestampUtc, notAfterUtc);
        }
    }

    /// <summary>Verifies a signed PE binary's Authenticode trust without checking a pin (useful for inspecting OS binaries or testing WinVerifyTrust directly).</summary>
    public static int RunWinVerifyTrust(string filePath, bool cacheOnlyRevocation = true)
    {
        var fileInfoPtr = nint.Zero;
        var filePathPtr = nint.Zero;
        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = filePathPtr,
                hFile = nint.Zero,
                pgKnownSubject = nint.Zero,
            };
            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = cacheOnlyRevocation ? 0u : WtdRevokeWholeChain,
                dwUnionChoice = WtdChoiceFile,
                pFile = fileInfoPtr,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = cacheOnlyRevocation ? WtdCacheOnlyUrlRetrieval : WtdRevocationCheckChainExcludeRoot,
            };

            var action = WinTrustActionGenericVerifyV2;
            var status = WinVerifyTrust(nint.Zero, ref action, ref data);

            // Always close the state handle.
            data.dwStateAction = WtdStateActionClose;
            _ = WinVerifyTrust(nint.Zero, ref action, ref data);
            return status;
        }
        finally
        {
            if (fileInfoPtr != nint.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != nint.Zero) Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    public static X509Certificate2? TryExtractSignerCertificate(string filePath)
    {
        const uint CertQueryObjectFile = 1;
        const uint CertQueryContentFlagPkcs7SignedEmbed = 1 << 10;
        const uint CertQueryFormatFlagBinary = 1 << 1;
        const uint CmsgSignerInfoParam = 6;
        const uint X509AsnEncoding = 0x00000001;
        const uint Pkcs7AsnEncoding = 0x00010000;

        nint certStore = nint.Zero;
        nint cryptMsg = nint.Zero;
        nint signerInfoPtr = nint.Zero;
        nint certContextPtr = nint.Zero;
        try
        {
            if (!CryptQueryObject(
                CertQueryObjectFile,
                filePath,
                CertQueryContentFlagPkcs7SignedEmbed,
                CertQueryFormatFlagBinary,
                0,
                out _,
                out _,
                out _,
                out certStore,
                out cryptMsg,
                nint.Zero))
            {
                return null;
            }

            if (certStore == nint.Zero || cryptMsg == nint.Zero)
                return null;

            uint signerInfoSize = 0;
            if (!CryptMsgGetParam(cryptMsg, CmsgSignerInfoParam, 0, nint.Zero, ref signerInfoSize) || signerInfoSize == 0)
                return null;

            signerInfoPtr = Marshal.AllocHGlobal((int)signerInfoSize);
            if (!CryptMsgGetParam(cryptMsg, CmsgSignerInfoParam, 0, signerInfoPtr, ref signerInfoSize))
                return null;

            var signerInfo = Marshal.PtrToStructure<CmsgSignerInfo>(signerInfoPtr);
            var lookupInfo = new CertInfo
            {
                Issuer = signerInfo.Issuer,
                SerialNumber = signerInfo.SerialNumber,
            };

            certContextPtr = CertFindCertificateInStore(
                certStore,
                X509AsnEncoding | Pkcs7AsnEncoding,
                0,
                0x000B0000, // CERT_FIND_SUBJECT_CERT
                ref lookupInfo,
                nint.Zero);

            if (certContextPtr == nint.Zero)
                return null;

            var certContext = Marshal.PtrToStructure<CertContext>(certContextPtr);
            if (certContext.pbCertEncoded == nint.Zero || certContext.cbCertEncoded == 0)
                return null;

            var encoded = new byte[certContext.cbCertEncoded];
            Marshal.Copy(certContext.pbCertEncoded, encoded, 0, encoded.Length);
            return X509CertificateLoader.LoadCertificate(encoded);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
        finally
        {
            if (certContextPtr != nint.Zero) CertFreeCertificateContext(certContextPtr);
            if (signerInfoPtr != nint.Zero) Marshal.FreeHGlobal(signerInfoPtr);
            if (cryptMsg != nint.Zero) CryptMsgClose(cryptMsg);
            if (certStore != nint.Zero) CertCloseStore(certStore, 0);
        }
    }

    /// <summary>
    /// Extracts the RFC 3161 (or Authenticode countersignature) signing timestamp UTC from a signed PE or MSI file, if present.
    /// Does not substitute for <see cref="RunWinVerifyTrust"/>; used alongside WinVerifyTrust to audit timestamp presence (M2).
    /// </summary>
    public static DateTimeOffset? TryExtractTimestampUtc(string filePath)
    {
        const uint CertQueryObjectFile = 1;
        const uint CertQueryContentFlagPkcs7SignedEmbed = 1 << 10;
        const uint CertQueryFormatFlagBinary = 1 << 1;
        const uint CmsgSignerInfoParam = 6;
        const string Rfc3161CounterSignOid = "1.3.6.1.4.1.311.3.3.1";
        const string AuthenticodeCounterSignOid = "1.2.840.113549.1.9.6";

        nint certStore = nint.Zero;
        nint cryptMsg = nint.Zero;
        nint signerInfoPtr = nint.Zero;
        try
        {
            if (!CryptQueryObject(
                CertQueryObjectFile,
                filePath,
                CertQueryContentFlagPkcs7SignedEmbed,
                CertQueryFormatFlagBinary,
                0,
                out _, out _, out _,
                out certStore,
                out cryptMsg,
                nint.Zero) || cryptMsg == nint.Zero)
            {
                return null;
            }

            uint size = 0;
            if (!CryptMsgGetParam(cryptMsg, CmsgSignerInfoParam, 0, nint.Zero, ref size) || size == 0)
                return null;

            signerInfoPtr = Marshal.AllocHGlobal((int)size);
            if (!CryptMsgGetParam(cryptMsg, CmsgSignerInfoParam, 0, signerInfoPtr, ref size))
                return null;

            var signerInfo = Marshal.PtrToStructure<CmsgSignerInfo>(signerInfoPtr);
            if (signerInfo.UnauthAttrs.cAttr == 0 || signerInfo.UnauthAttrs.rgAttr == nint.Zero)
                return null;

            var attrSize = Marshal.SizeOf<CryptAttribute>();
            for (var i = 0; i < signerInfo.UnauthAttrs.cAttr; i++)
            {
                var attr = Marshal.PtrToStructure<CryptAttribute>(signerInfo.UnauthAttrs.rgAttr + (i * attrSize));
                var oid = Marshal.PtrToStringAnsi(attr.pszObjId);
                if (attr.cValue == 0 || attr.rgValue == nint.Zero) continue;
                var blob = Marshal.PtrToStructure<CryptoApiBlob>(attr.rgValue);
                if (blob.cbData == 0 || blob.pbData == nint.Zero) continue;
                var der = new byte[blob.cbData];
                Marshal.Copy(blob.pbData, der, 0, der.Length);

                if (oid == Rfc3161CounterSignOid && TryParseRfc3161Timestamp(der) is { } rfcTs)
                    return rfcTs;
                if (oid == AuthenticodeCounterSignOid && TryFindAsnTime(der) is { } authTs)
                    return authTs;
            }
            return null;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or FormatException)
        {
            return null;
        }
        finally
        {
            if (signerInfoPtr != nint.Zero) Marshal.FreeHGlobal(signerInfoPtr);
            if (cryptMsg != nint.Zero) CryptMsgClose(cryptMsg);
            if (certStore != nint.Zero) CertCloseStore(certStore, 0);
        }
    }

    private static DateTimeOffset? TryParseRfc3161Timestamp(byte[] der)
    {
        // RFC 3161 TimeStampToken is a CMS ContentInfo wrapping SignedData whose encapContentInfo (OID 1.2.840.113549.1.9.16.1.4)
        // holds an OCTET STRING containing TSTInfo { version, policy, messageImprint, serialNumber, genTime GeneralizedTime, ... }.
        try
        {
            var outer = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.BER);
            var ci = outer.ReadSequence();
            _ = ci.ReadObjectIdentifier(); // 1.2.840.113549.1.7.2 (signedData)
            var sdWrap = ci.ReadSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            var sd = sdWrap.ReadSequence();
            _ = sd.ReadInteger(); // version
            _ = sd.ReadSetOf(); // digestAlgorithms
            var eci = sd.ReadSequence();
            var eciOid = eci.ReadObjectIdentifier();
            if (eciOid != "1.2.840.113549.1.9.16.1.4") return null; // id-ct-TSTInfo
            var eContentWrap = eci.ReadSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            var tstBytes = eContentWrap.ReadOctetString();
            var tstReader = new System.Formats.Asn1.AsnReader(tstBytes, System.Formats.Asn1.AsnEncodingRules.BER);
            var tst = tstReader.ReadSequence();
            _ = tst.ReadInteger(); // version
            _ = tst.ReadObjectIdentifier(); // policy
            _ = tst.ReadSequence(); // messageImprint
            _ = tst.ReadInteger(); // serialNumber
            return tst.ReadGeneralizedTime().ToUniversalTime();
        }
        catch (System.Formats.Asn1.AsnContentException)
        {
            return null;
        }
    }

    private static DateTimeOffset? TryFindAsnTime(byte[] der)
    {
        // Legacy Authenticode countersignature: SignerInfo with authenticatedAttribute 1.2.840.113549.1.9.5 (signingTime).
        try
        {
            var r = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.BER);
            var si = r.ReadSequence();
            while (si.HasData)
            {
                var tag = si.PeekTag();
                if (tag.TagClass == System.Formats.Asn1.TagClass.ContextSpecific && tag.TagValue == 0)
                {
                    var attrs = si.ReadSetOf(tag);
                    while (attrs.HasData)
                    {
                        var attr = attrs.ReadSequence();
                        var attrOid = attr.ReadObjectIdentifier();
                        var vals = attr.ReadSetOf();
                        if (attrOid == "1.2.840.113549.1.9.5" && vals.HasData)
                        {
                            var vt = vals.PeekTag();
                            if (vt == System.Formats.Asn1.Asn1Tag.UtcTime) return vals.ReadUtcTime().ToUniversalTime();
                            if (vt == System.Formats.Asn1.Asn1Tag.GeneralizedTime) return vals.ReadGeneralizedTime().ToUniversalTime();
                        }
                    }
                    break;
                }
                _ = si.ReadEncodedValue();
            }
            return null;
        }
        catch (System.Formats.Asn1.AsnContentException)
        {
            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptAttribute
    {
        public nint pszObjId;
        public uint cValue;
        public nint rgValue;
    }

    internal static string? NormalizeThumbprint(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var clean = raw.Replace(" ", "", StringComparison.Ordinal).Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();
        if (clean.Length != 64) return null;
        foreach (var ch in clean)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F')))
                return null;
        }
        return clean;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptoApiBlob
    {
        public uint cbData;
        public nint pbData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptAlgorithmIdentifier
    {
        public nint pszObjId;
        public CryptoApiBlob Parameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CmsgSignerInfo
    {
        public uint dwVersion;
        public CryptoApiBlob Issuer;
        public CryptoApiBlob SerialNumber;
        public CryptAlgorithmIdentifier HashAlgorithm;
        public CryptAlgorithmIdentifier HashEncryptionAlgorithm;
        public CryptoApiBlob EncryptedHash;
        public CryptAttributes AuthAttrs;
        public CryptAttributes UnauthAttrs;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptAttributes
    {
        public uint cAttr;
        public nint rgAttr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertInfo
    {
        public uint dwVersion;
        public CryptoApiBlob SerialNumber;
        public CryptAlgorithmIdentifier SignatureAlgorithm;
        public CryptoApiBlob Issuer;
        public long NotBefore;
        public long NotAfter;
        public CryptoApiBlob Subject;
        public CertPublicKeyInfo SubjectPublicKeyInfo;
        public CryptBitBlob IssuerUniqueId;
        public CryptBitBlob SubjectUniqueId;
        public uint cExtension;
        public nint rgExtension;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptBitBlob
    {
        public uint cbData;
        public nint pbData;
        public uint cUnusedBits;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertPublicKeyInfo
    {
        public CryptAlgorithmIdentifier Algorithm;
        public CryptBitBlob PublicKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertContext
    {
        public uint dwCertEncodingType;
        public nint pbCertEncoded;
        public uint cbCertEncoded;
        public nint pCertInfo;
        public nint hCertStore;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptQueryObject(
        uint dwObjectType,
        [MarshalAs(UnmanagedType.LPWStr)] string pvObject,
        uint dwExpectedContentTypeFlags,
        uint dwExpectedFormatTypeFlags,
        uint dwFlags,
        out uint pdwMsgAndCertEncodingType,
        out uint pdwContentType,
        out uint pdwFormatType,
        out nint phCertStore,
        out nint phMsg,
        nint ppvContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgGetParam(
        nint hCryptMsg,
        uint dwParamType,
        uint dwIndex,
        nint pvData,
        ref uint pcbData);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CertFindCertificateInStore(
        nint hCertStore,
        uint dwCertEncodingType,
        uint dwFindFlags,
        uint dwFindType,
        ref CertInfo pvFindPara,
        nint pPrevCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertFreeCertificateContext(nint pCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgClose(nint hCryptMsg);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertCloseStore(nint hCertStore, uint dwFlags);
}
