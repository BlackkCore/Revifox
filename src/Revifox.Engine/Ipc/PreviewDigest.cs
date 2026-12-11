using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Ipc;

/// <summary>
/// The ONE function that binds a live ApplyBatch to the preview the user approved: SHA-256 (lowercase hex) over a length-prefixed encoding of everything
/// that decides what an entry would do on this PC right now. It runs on RESOLVED entries (typed parameters substituted, startup template bound) and only
/// reads (<see cref="ISystemAdapter.Detect"/>, never the executor or the journal). The batch id and the approvals are deliberately not inputs.
/// No key is needed: the engine recomputes it and only compares; a client cannot gain anything by computing it itself.
/// </summary>
public static class PreviewDigest
{
    /// <summary>SHA-256 of the loaded catalog, computed once per session, so a reconnect that loads another catalog changes every digest.</summary>
    public static string CatalogHash(IEngineCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        return CatalogHash(new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [.. catalog.All()] });
    }

    public static string CatalogHash(Revifox.Catalog.Catalog catalog)
    {
        var json = CatalogJson.Serialize(catalog);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }

    public static string? Compute(CatalogEntry entry, IReadOnlyDictionary<Operation, StateSnapshot?> snapshots, string featureVersion, WindowsEdition? edition, IReadOnlyDictionary<string, string>? boundFingerprints, string catalogHash, IReadOnlyList<ParameterValue> parameters, ApplyWarning warning = default, string? forwardSafety = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(snapshots);
        if (forwardSafety is null && ValidationGate.HardwareProblem(entry) is not null) return null;
        var b = new StringBuilder();
        void Field(string s) => b.Append(s.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(s).Append(';');

        Field("revifox-preview-v1");
        Field(entry.Id);
        Field(Enum.GetName(entry.Tier) ?? "?");
        Field(Enum.GetName(entry.Reversibility) ?? "?");
        Field(Enum.GetName(ExecutionGate.StatusFor(entry, featureVersion, edition)) ?? "?");
        Field(featureVersion);
        Field(edition is { } e ? Enum.GetName(e) ?? "?" : "unknown");
        Field(catalogHash);
        if (forwardSafety is not null) Field(forwardSafety);
        Field((warning.Untested ? "untested" : "-") + "," + (warning.OutOfSupport ? "out-of-support" : "-"));
        var overrides = parameters.Where(p => p.EntryId == entry.Id).OrderBy(p => p.OpIndex).ToList();
        Field(overrides.Count.ToString(CultureInfo.InvariantCulture));
        foreach (var parameter in overrides)
        {
            Field(parameter.OpIndex.ToString(CultureInfo.InvariantCulture));
            Field(parameter.Value.ToString(CultureInfo.InvariantCulture));
        }
        Field(entry.Apply.Count.ToString(CultureInfo.InvariantCulture));
        foreach (var op in entry.Apply)
        {
            if (OperationInfo.Validate(op) is { } invalid)
            {
                // Never probe an operation the engine would refuse (protected or malformed target); the reason still binds the digest.
                Field("invalid"); Field(invalid);
                continue;
            }
            Field(OperationCodec.Encode(op));
            Field(OperationInfo.ExpectedValue(op));
            if (snapshots[op] is not { } state) return null;
            Field(state.Serialize());
            Field(boundFingerprints is not null && boundFingerprints.TryGetValue(OperationInfo.TargetOf(op), out var bound) ? bound : "-");
        }
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(b.ToString())));
    }
}
