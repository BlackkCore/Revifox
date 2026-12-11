using System.Reflection;
using System.Security.Cryptography;

namespace Revifox.Catalog.Tests;

/// <summary>The Catalog assembly verifies; it never signs, never holds private keys and never touches the network.</summary>
public class SigningHygieneTests
{
    private static IEnumerable<string> SourceLines()
    {
        var src = Path.Combine(SchemaTests.RepoRoot(), "src", "Revifox.Catalog");
        foreach (var file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains(Path.Combine("obj", ""), StringComparison.Ordinal) && !f.Contains(Path.Combine("bin", ""), StringComparison.Ordinal)))
            foreach (var line in File.ReadLines(file).Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)))
                yield return Path.GetFileName(file) + ": " + line;
    }

    [Fact]
    public void Catalog_sources_reference_no_private_key_or_signing_or_network_api()
    {
        string[] banned =
        [
            "ImportECPrivateKey", "ImportPkcs8PrivateKey", "ImportEncryptedPkcs8PrivateKey", "ImportFromPem", "ImportFromEncryptedPem",
            "ExportPkcs8PrivateKey", "ExportECPrivateKey", "ExportEncryptedPkcs8PrivateKey", "ExportParameters(true)",
            "SignData", "SignHash", "GenerateKey", "ECDsa.Create(ECCurve", "CngKey", "RSA.", "X509Certificate",
            "System.Net", "HttpClient", "Socket", "WebClient", "WebRequest", "Dns.", "NamedPipe",
        ];
        foreach (var line in SourceLines())
            foreach (var b in banned)
                Assert.False(line.Contains(b, StringComparison.Ordinal), $"'{b}' in {line.Trim()}");
    }

    [Fact]
    public void Catalog_assembly_references_no_network_assembly()
    {
        var refs = typeof(CatalogVerifier).Assembly.GetReferencedAssemblies().Select(a => a.Name ?? "").ToList();
        Assert.DoesNotContain(refs, r => r.StartsWith("System.Net", StringComparison.Ordinal));
        Assert.DoesNotContain(refs, r => r.Contains("BouncyCastle", StringComparison.OrdinalIgnoreCase) || r.Contains("Sodium", StringComparison.OrdinalIgnoreCase) || r.Contains("NSec", StringComparison.Ordinal));
    }

    [Fact]
    public void Catalog_public_api_exposes_no_key_object()
    {
        var keyTypes = new[] { typeof(AsymmetricAlgorithm), typeof(ECDsa), typeof(RSA), typeof(CngKey), typeof(HttpClient) };
        foreach (var t in typeof(CatalogVerifier).Assembly.GetExportedTypes())
            foreach (var m in t.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                var types = m switch
                {
                    MethodBase mb => mb.GetParameters().Select(p => p.ParameterType).Append(mb is MethodInfo mi ? mi.ReturnType : typeof(void)),
                    PropertyInfo pi => [pi.PropertyType],
                    FieldInfo fi => [fi.FieldType],
                    _ => [],
                };
                foreach (var ty in types) Assert.DoesNotContain(keyTypes, k => k.IsAssignableFrom(ty));
            }
    }

    [Fact]
    public void The_platform_has_no_ed25519_so_the_ecdsa_p256_decision_in_CatalogCodec_still_holds()
    {
        // Evidence for the recorded crypto decision. If this fails, a runtime now ships Ed25519: revisit CatalogCodec's CRYPTO DECISION.
        var names = typeof(ECDsa).Assembly.GetExportedTypes().Select(t => t.Name);
        Assert.DoesNotContain(names, n => n.Contains("Ed25519", StringComparison.OrdinalIgnoreCase) || n.Contains("EdDsa", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Constant_time_comparison_is_used_for_hash_checks()
    {
        var verifier = File.ReadAllText(Path.Combine(SchemaTests.RepoRoot(), "src", "Revifox.Catalog", "Signing", "CatalogVerifier.cs"));
        Assert.Contains("CryptographicOperations.FixedTimeEquals", verifier, StringComparison.Ordinal);
    }

    [Fact]
    public void Verifier_and_store_take_time_from_their_caller_never_from_the_system_clock()
    {
        foreach (var line in SourceLines().Where(l => l.StartsWith("CatalogVerifier.cs", StringComparison.Ordinal) || l.StartsWith("CatalogStore.cs", StringComparison.Ordinal) || l.StartsWith("CatalogCodec.cs", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("DateTime.Now", line, StringComparison.Ordinal);
            Assert.DoesNotContain("DateTime.UtcNow", line, StringComparison.Ordinal);
            Assert.DoesNotContain("DateTimeOffset.UtcNow", line, StringComparison.Ordinal);
            Assert.DoesNotContain("TimeProvider.System", line, StringComparison.Ordinal);
            Assert.DoesNotContain("File.", line, StringComparison.Ordinal);
        }
    }
}
