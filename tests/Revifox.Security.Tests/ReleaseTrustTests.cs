using System.Text.Json;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Engine.Host;

namespace Revifox.Security.Tests;

/// <summary>The trust anchors this source tree compiles in and the signed fix list it ships. File reads only.</summary>
public sealed class ReleaseTrustTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Revifox.sln not found.");
    }

    [Fact]
    public void A_publisher_certificate_is_pinned_as_a_sha256_thumbprint()
    {
        var pin = Assert.Single(EngineHostTrustConfig.ProductionPublisherThumbprints);
        Assert.Matches("^[0-9A-F]{64}$", pin);
    }

    [Fact]
    public void The_shipped_fix_list_verifies_against_the_pinned_root_and_matches_the_reviewed_entries()
    {
        var signed = Path.Combine(RepoRoot(), "catalog", "signed");
        byte[] Read(string name) => File.ReadAllBytes(Path.Combine(signed, name));
        var catalog = Read(Manifest.CatalogArtifactName);
        var keyList = Read(CatalogFiles.KeyList);
        using var json = JsonDocument.Parse(keyList);
        var inside = DateTimeOffset.FromUnixTimeSeconds(FindNumber(json.RootElement, "notBefore")).AddHours(1);

        var result = CatalogVerifier.Verify(
            new CatalogBundle(keyList, Read(CatalogFiles.Manifest), null, null,
                new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catalog }),
            VerifierState.Initial, inside, "1.0.0",
            Convert.FromHexString(EngineHostTrustConfig.ProductionRootPublicKeyHex));

        Assert.True(result.IsAccepted, $"{result.Status}: {result.Reason}");
        var version = result.Catalog!.Version;
        Assert.Equal(CatalogSigner.Assemble(Path.Combine(RepoRoot(), "catalog", "entries"), version), catalog);
    }

    private static long FindNumber(JsonElement element, string name)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (property.NameEquals(name)) return property.Value.GetInt64();
                if (property.Value.ValueKind == JsonValueKind.Object) return FindNumber(property.Value, name);
            }
        }
        throw new InvalidOperationException($"'{name}' not found in the key list.");
    }
}
