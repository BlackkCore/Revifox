using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Revifox.Engine.Windows.V1;

namespace Revifox.Engine.Windows.Tests;

/// <summary>The O&amp;O signer must be the publisher itself, not a certificate that merely mentions it.</summary>
public sealed class PublisherCheckTests
{
    private static X509Certificate2 Cert(string subject)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(new X500DistinguishedName(subject), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Theory]
    [InlineData("CN=O&O Software GmbH, O=O&O Software GmbH, C=DE", true)]
    [InlineData("CN=Evil Corp, O=O&O Software GmbH Imitation, C=US", false)]
    [InlineData("CN=O&O Software GmbH, O=Somebody Else", false)]            // only the common name matches
    [InlineData("CN=Somebody Else, O=O&O Software GmbH", false)]            // only the organisation matches
    [InlineData("CN=Evil, OU=O&O Software GmbH, O=Evil", false)]            // the words in an unrelated field
    [InlineData("CN=O&O Software, O=O&O Software", false)]                  // a prefix is not the publisher
    public void Only_the_exact_publisher_is_accepted(string subject, bool expected)
    {
        using var cert = Cert(subject);
        Assert.Equal(expected, OosuLauncher.IsOandOPublisher(cert));
    }
}
