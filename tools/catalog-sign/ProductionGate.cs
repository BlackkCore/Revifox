using System.Security.Cryptography;
using Revifox.Catalog;

namespace Revifox.CatalogSign;

/// <summary>
/// The production catalog gate. It is independent of Authenticode and of any build switch: whatever the package carries, the directory that ships must be a
/// COMPLETE, CURRENT, exactly-assembled release signed under the production pins, or the release stops. Pins are parameters so a disposable-root candidate goes through
/// the very same code as the real release. Every check is a refusal; there is no warning level.
/// </summary>
public static class ProductionGate
{
    /// <summary>Files a production catalog directory must hold. Anything else must be a manifest-listed artifact (the verifier enforces that exactly).</summary>
    public static readonly string[] RequiredFiles = [CatalogFiles.KeyList, CatalogFiles.Manifest, CatalogFiles.Timestamp, CatalogFiles.Revocations, Manifest.CatalogArtifactName];

    /// <summary>The bundle must still be fully current this long after the check, so it is not stale the moment it is published.</summary>
    public static readonly TimeSpan FreshnessMargin = TimeSpan.FromHours(24);

    /// <returns>Every reason the directory may not ship; empty means it may.</returns>
    public static IReadOnlyList<string> Check(string directory, string entriesDirectory, string rootPublicHex, string releaseRootPublicHex, string engineVersion, DateTimeOffset now)
    {
        var failures = new List<string>();
        byte[] root = Spki(rootPublicHex, "catalog root pin", failures);
        byte[] release = Spki(releaseRootPublicHex, "release root pin", failures);
        if (root.Length > 0 && release.Length > 0 && CatalogCodec.KeyId(root) == CatalogCodec.KeyId(release))
            failures.Add("The catalog root and the release root are the same key; the roles must be distinct.");
        if (!Directory.Exists(directory)) { failures.Add("The signed catalog directory is missing."); return failures; }

        var missing = RequiredFiles.Where(n => !File.Exists(Path.Combine(directory, n))).ToList();
        if (missing.Count > 0) failures.Add("Missing from the signed catalog directory: " + string.Join(", ", missing) + ".");
        if (missing.Count > 0 || root.Length == 0) return failures;

        byte[] Read(string n) => File.ReadAllBytes(Path.Combine(directory, n));
        var fixedNames = new[] { CatalogFiles.KeyList, CatalogFiles.Manifest, CatalogFiles.Timestamp, CatalogFiles.Revocations };
        var artifacts = Directory.EnumerateFiles(directory).Select(Path.GetFileName).Where(n => n is not null && !fixedNames.Contains(n))
            .ToDictionary(n => n!, n => Read(n!), StringComparer.Ordinal);
        var bundle = new CatalogBundle(Read(CatalogFiles.KeyList), Read(CatalogFiles.Manifest), Read(CatalogFiles.Timestamp), Read(CatalogFiles.Revocations), artifacts);

        // 1. exact reviewed content: the shipped catalog is byte-for-byte what the reviewed entries assemble to, at the version it declares
        try
        {
            var version = CatalogJson.Deserialize(System.Text.Encoding.UTF8.GetString(artifacts[Manifest.CatalogArtifactName])).Version;
            if (!CryptographicOperations.FixedTimeEquals(CatalogSigner.Assemble(entriesDirectory, version), artifacts[Manifest.CatalogArtifactName]))
                failures.Add("catalog.json is not what the reviewed entries assemble to (stale or edited).");
        }
        catch (Exception ex) when (ex is SigningException or CatalogFormatException or ArgumentException or IOException)
        {
            failures.Add("catalog.json or the reviewed entries cannot be compared: " + ex.Message);
        }

        // 2. verified under the production roots, accepted with NO warning, now and still after the margin (so wrong-root, development-signed, unsigned, expired
        // keylist, stale or mismatched timestamp and an incomplete revocation list all land here)
        foreach (var at in new[] { now, now + FreshnessMargin })
        {
            var r = CatalogVerifier.Verify(bundle, VerifierState.Initial, at, engineVersion, root);
            if (!r.IsAccepted) { failures.Add($"Not accepted at {at:u}: {r.Status} {r.Reason}" + (r.LintCodes.Count > 0 ? " (" + string.Join(", ", r.LintCodes) + ")" : "") + "."); break; }
            if (r.Warnings.Count > 0) { failures.Add($"Accepted only with warnings at {at:u}: {string.Join(", ", r.Warnings)}."); break; }
        }
        return failures;
    }

    private static byte[] Spki(string hex, string what, List<string> failures)
    {
        if (string.IsNullOrWhiteSpace(hex)) { failures.Add($"The {what} is empty."); return []; }
        try
        {
            var bytes = Convert.FromHexString(hex.Trim());
            using var probe = ECDsa.Create();
            probe.ImportSubjectPublicKeyInfo(bytes, out _);
            return bytes;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            failures.Add($"The {what} is not a SubjectPublicKeyInfo.");
            return [];
        }
    }
}
