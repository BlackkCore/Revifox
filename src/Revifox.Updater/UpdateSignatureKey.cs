namespace Revifox.Updater;

/// <summary>
/// Pinned ECDSA P-256 public key used by <see cref="PortableReleaseUpdater"/> to verify
/// <c>.zip.sig256</c> signatures attached to official GitHub Releases.
/// </summary>
/// <remarks>
/// Before tagging a public release, generate an ECDSA P-256 keypair:
/// <code>
/// openssl ecparam -name prime256v1 -genkey -noout -out revifox-update-signing.pem
/// openssl ec -in revifox-update-signing.pem -pubout -out revifox-update-public.pem
/// </code>
/// Paste the contents of <c>revifox-update-public.pem</c> into <see cref="PublicKeyPem"/> and
/// store <c>revifox-update-signing.pem</c> in the GitHub <c>release</c> environment secret
/// <c>UPDATE_SIGNING_KEY</c>. The release workflow verifies that the secret key matches this
/// embedded public key before signing and publishing.
/// </remarks>
public static class UpdateSignatureKey
{
    public const string PublicKeyPem = """
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEt6f47yjElKzsZ2njKtcaND/RENH9
jkQHtmIMBu4g770Ypvg2XxU2+gBOO47TgwjTHpBZQ7EHTTBg3x9gSXckrQ==
-----END PUBLIC KEY-----
""";

    public static bool IsConfigured =>
        !string.IsNullOrWhiteSpace(PublicKeyPem) &&
        PublicKeyPem.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal);
}
