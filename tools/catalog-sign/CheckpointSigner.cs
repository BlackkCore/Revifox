using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.CatalogSign;

/// <summary>
/// Signs the next trust checkpoint from the previous one, for a renewal, a revocation or a new release. Everything the previous checkpoint
/// established is carried forward: sequence, epochs and minimum versions never go down, and a revocation or an approved verifier is only
/// removed by naming it as revoked. The previous checkpoint is authenticated before anything is copied from it.
/// </summary>
internal static class CheckpointSigner
{
    internal const int MaxValidDays = (int)(TrustCheckpointV1.MaxLifetimeSeconds / 86400);
    private const string VerifierVersion = "1.1.0";

    internal sealed record Changes
    {
        public long? Sequence { get; init; }
        public long? Epoch { get; init; }
        public required long IssuedAtUnix { get; init; }
        public int ValidDays { get; init; } = MaxValidDays;
        public string? MinReleaseVersion { get; init; }
        public long? MinCatalogVersion { get; init; }
        public TrustArchitecture Architecture { get; init; } = TrustArchitecture.X64;
        public IReadOnlyList<string> AddVerifiers { get; init; } = [];
        public IReadOnlyList<string> RevokeVerifiers { get; init; } = [];
        public IReadOnlyList<string> RevokeReleases { get; init; } = [];
        public IReadOnlyList<string> RevokeKeys { get; init; } = [];
        public IReadOnlyList<string> RevokeInterpreters { get; init; } = [];
    }

    /// <param name="previous">The last published checkpoint, or null for the very first one of this trust.</param>
    /// <param name="previousPublic">The release key that signed <paramref name="previous"/>, only when it is not <paramref name="release"/> (root recovery).</param>
    internal static byte[] Next(ECDsa release, TrustEnvironment environment, string channel, byte[]? previous, Changes c, byte[]? previousPublic = null)
    {
        if (c.ValidDays is < 1 or > MaxValidDays) throw new SigningException($"A checkpoint is valid for 1 to {MaxValidDays} days.");
        TrustCheckpointV1? old = null;
        long oldEpoch = 0;
        if (previous is not null)
        {
            var spki = previousPublic ?? release.ExportSubjectPublicKeyInfo();
            if (!TrustEnvelopeCodec.TryOpenCheckpoint(previous, environment, channel, out var envelope, out var input, out var why) || envelope is null)
                throw new SigningException($"The previous checkpoint cannot be read for this profile ({why}).");
            if (envelope.KeyId != CatalogCodec.KeyId(spki) || !TrustEnvelopeCodec.VerifySignature(spki, input, envelope.Signature))
                throw new SigningException("The previous checkpoint is not signed by the expected release key.");
            old = envelope.Payload;
            oldEpoch = envelope.Epoch;
        }

        var sequence = c.Sequence ?? (old?.Sequence ?? 0) + 1;
        var epoch = c.Epoch ?? Math.Max(oldEpoch, 1);
        if (old is not null && (sequence <= old.Sequence || epoch < oldEpoch))
            throw new SigningException("The sequence must go up and the epoch must not go down.");
        var minimum = c.MinReleaseVersion ?? old?.MinReleaseVersion ?? throw new SigningException("The first checkpoint needs a minimum release version.");
        if (!SemanticVersion.TryParse(minimum, out var minimumVersion)
            || old is not null && SemanticVersion.TryParse(old.MinReleaseVersion, out var oldMinimum) && minimumVersion!.CompareTo(oldMinimum) < 0)
            throw new SigningException("The minimum release version is invalid or lower than before.");
        var catalogVersion = c.MinCatalogVersion ?? old?.MinCatalogVersion ?? 1;
        if (catalogVersion < (old?.MinCatalogVersion ?? 1)) throw new SigningException("The minimum catalog version must not go down.");

        var revokedVerifiers = Union(old?.RevokedVerifierSha256s, c.RevokeVerifiers.Select(h => h.ToLowerInvariant()));
        var verifiers = (old?.ApprovedVerifiers ?? []).ToList();
        foreach (var path in c.AddVerifiers)
        {
            using var file = File.OpenRead(path);
            var added = new ApprovedVerifierRecord
            {
                Version = VerifierVersion, Architecture = c.Architecture, ByteLength = file.Length,
                Sha256 = Convert.ToHexStringLower(SHA256.HashData(file)),
            };
            if (revokedVerifiers.Contains(added.Sha256)) throw new SigningException("A revoked verifier cannot be approved again.");
            if (verifiers.All(v => v.Sha256 != added.Sha256)) verifiers.Add(added);
        }
        verifiers.RemoveAll(v => revokedVerifiers.Contains(v.Sha256));

        var checkpoint = new TrustCheckpointV1
        {
            SchemaVersion = 1, Sequence = sequence, IssuedAtUnix = c.IssuedAtUnix, ExpiresAtUnix = checked(c.IssuedAtUnix + c.ValidDays * 86400L),
            MinReleaseVersion = minimum, MinReleaseEpoch = old?.MinReleaseEpoch ?? epoch, MinCatalogEpoch = old?.MinCatalogEpoch ?? 1, MinCatalogVersion = catalogVersion,
            ApprovedVerifiers = verifiers,
            RevokedKeyIds = Union(old?.RevokedKeyIds, c.RevokeKeys.Select(k => k.ToLowerInvariant())),
            RevokedReleaseVersions = Union(old?.RevokedReleaseVersions, c.RevokeReleases),
            RevokedVerifierSha256s = revokedVerifiers,
            RevokedInterpreterVersions = Union(old?.RevokedInterpreterVersions, c.RevokeInterpreters),
        };
        if (!TrustEnvelopeCodec.ValidateCheckpoint(checkpoint, out var error)) throw new SigningException(error);
        return TrustSigner.SignCheckpoint(release, environment, channel, epoch, checkpoint);
    }

    private static string[] Union(IReadOnlyList<string>? old, IEnumerable<string> added) =>
        [.. (old ?? []).Union(added, StringComparer.Ordinal).Order(StringComparer.Ordinal)];
}
