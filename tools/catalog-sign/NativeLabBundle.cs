using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Updater;

namespace Revifox.CatalogSign;

internal static class NativeLabBundle
{
    internal static string Sign(string full, string helper, string verifier, string releasePem, byte[] catalogKey,
        TrustArchitecture architecture, string version, string revision, long epoch, long monotonic, long sequence, long issued, string output, bool production = false, string? interpreterVersion = null,
        byte[]? previousCheckpoint = null, byte[]? previousReleasePublic = null)
    {
        const string inactiveEngineAssembly = "Revifox.Engine.Host.dll";
        // The same signing code for both profiles; the envelopes are domain-separated by environment and channel, so neither verifies under the other.
        var dev = production ? TrustEnvironment.Production : TrustEnvironment.Development;
        var channel = production ? TrustChannels.ProductionStable : TrustChannels.DevelopmentFixture;
        const string artifact = "payload.rvfx";
        full = Path.GetFullPath(full);
        helper = Path.GetFullPath(helper);
        output = Path.GetFullPath(output);
        if (Directory.Exists(output) || AppPaths.IsPathUnderRoot(output, full) || AppPaths.IsPathUnderRoot(output, helper))
            throw new SigningException("Choose a new independent output directory.");
        using var release = ECDsa.Create();
        release.ImportFromPem(releasePem);
        using var catalog = ECDsa.Create();
        catalog.ImportSubjectPublicKeyInfo(catalogKey, out var read);
        if (read != catalogKey.Length || catalog.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7"
            || release.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(catalogKey))
            throw new SigningException("Use distinct P-256 release and catalog keys.");

        var files = Inventory(full).OrderBy(m => m.RelativeMember, StringComparer.Ordinal).ToArray();
        var keys = files.ToDictionary(f => f.RelativeMember, StringComparer.Ordinal);
        var helperFiles = Inventory(helper).OrderBy(m => m.RelativeMember, StringComparer.Ordinal).ToArray();
        var active = keys.ContainsKey(AppPaths.EngineHostExeName);
        if (helperFiles.Any(f => !keys.TryGetValue(f.RelativeMember, out var fullMember) || f != fullMember)
            || !keys.ContainsKey(AppPaths.AppExeName) || files.Any(f => f.RelativeMember != AppPaths.EngineHostExeName
                && Path.GetFileName(f.RelativeMember).Equals(AppPaths.EngineHostExeName, StringComparison.OrdinalIgnoreCase))
            || helperFiles.Any(f => f.RelativeMember.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && f.RelativeMember != AppPaths.EngineHostExeName)
            || (active ? keys.ContainsKey(inactiveEngineAssembly)
                    || !helperFiles.Any(f => f.RelativeMember == AppPaths.EngineHostExeName)
                    || !helperFiles.Any(f => f.RelativeMember == NativeHostImagePolicy.SqliteMember)
                    || files.Any(f => f.RelativeMember != NativeHostImagePolicy.SqliteMember
                        && Path.GetFileName(f.RelativeMember).Equals(NativeHostImagePolicy.SqliteMember, StringComparison.OrdinalIgnoreCase))
                : !helperFiles.Any(f => f.RelativeMember == inactiveEngineAssembly)))
            throw new SigningException("Use an identical helper subset containing the native engine and SQLite, or the inactive managed engine assembly.");
        if (active)
        {
            using var engine = File.OpenRead(Path.Combine(full, AppPaths.EngineHostExeName));
            using var sqlite = File.OpenRead(Path.Combine(full, NativeHostImagePolicy.SqliteMember));
            NativeHostImagePolicy.Verify(engine, architecture, sqlite: false);
            NativeHostImagePolicy.Verify(sqlite, architecture, sqlite: true);
        }
        var manifest = new InnerPayloadManifestV1
        {
            SchemaVersion = 1, Product = "revifox", Version = version, MonotonicVersion = monotonic, Architecture = architecture,
            UpgradeCode = OuterReleaseRecordV1.ExpectedUpgradeCode, SourceRevision = revision, RequiredCatalogKeyId = CatalogCodec.KeyId(catalogKey),
            MinCatalogVersion = 1, MinPolicyEpoch = 1, InterpreterVersion = interpreterVersion ?? version, JournalDecoderVersion = InnerPayloadManifestV1.CurrentJournalDecoderVersion, ClosureMembers = files,
            FeatureSets = [new() { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = files.Select(f => f.RelativeMember).ToArray() },
                new() { FeatureName = InnerPayloadManifestV1.MinimalHelperFeatureName, MemberNames = helperFiles.Select(f => f.RelativeMember).ToArray() }],
        };
        if (!TrustEnvelopeCodec.ValidateInnerManifest(manifest, out var error)) throw new SigningException(error);
        var total = files.Sum(f => f.ByteLength);
        if (total is <= 0 or > TrustEnvelopeCodec.MaxArtifactBytes) throw new SigningException("Native payload size is out of bounds.");
        var inner = TrustSigner.SignInnerManifest(release, dev, channel, epoch, manifest);
        // A first release starts the chain; every later one carries the previous floors, revocations and approved verifiers forward.
        var signedCheckpoint = CheckpointSigner.Next(release, dev, channel, previousCheckpoint, new CheckpointSigner.Changes
        {
            Sequence = sequence, Epoch = epoch, IssuedAtUnix = issued, Architecture = architecture, AddVerifiers = [verifier],
            MinReleaseVersion = previousCheckpoint is null ? version : null,
        }, previousReleasePublic);

        Directory.CreateDirectory(output);
        using var payload = new FileStream(Path.Combine(output, artifact), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        foreach (var member in files)
        {
            using var input = File.OpenRead(Path.Combine(full, member.RelativeMember));
            if (input.Length != member.ByteLength || Convert.ToHexStringLower(SHA256.HashData(input)) != member.Sha256)
                throw new SigningException("Build layout changed during authoring.");
            input.Position = 0;
            input.CopyTo(payload);
        }
        payload.Position = 0;
        var outer = new OuterReleaseRecordV1
        {
            SchemaVersion = 1, Product = "revifox", ArtifactKind = ReleaseArtifactKind.NativeInstallPayload, Version = version, MonotonicVersion = monotonic,
            Architecture = architecture, UpgradeCode = manifest.UpgradeCode, SourceRevision = revision, ArtifactName = artifact,
            ArtifactByteLength = payload.Length, ArtifactSha256 = Convert.ToHexStringLower(SHA256.HashData(payload)), InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(inner),
            MinCheckpointSequence = sequence, MinOsBuild = 22000, SupportedFeatures = manifest.FeatureSets.Select(f => f.FeatureName).ToArray(),
        };
        if (!TrustEnvelopeCodec.ValidateOuterRecord(outer, out error)) throw new SigningException(error);
        File.WriteAllBytes(Path.Combine(output, "inner-manifest.json"), inner);
        File.WriteAllBytes(Path.Combine(output, "release.json"), TrustSigner.SignOuterRecord(release, dev, channel, epoch, outer));
        File.WriteAllBytes(Path.Combine(output, "checkpoint.json"), signedCheckpoint);
        return TrustEnvelopeCodec.DigestHex(signedCheckpoint);
    }

    private static IEnumerable<ClosureMemberV1> Inventory(string root)
    {
        var directories = new Stack<string>();
        directories.Push(root);
        while (directories.TryPop(out var dir))
        {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) throw new SigningException("Build layout contains a link.");
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                var attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.ReparsePoint) != 0) throw new SigningException("Build layout contains a link.");
                if ((attributes & FileAttributes.Directory) != 0) { directories.Push(path); continue; }
                var relative = Path.GetRelativePath(root, path).Replace('\\', '/');
                using var input = File.OpenRead(path);
                yield return new ClosureMemberV1
                {
                    RelativeMember = relative, ByteLength = input.Length, Sha256 = Convert.ToHexStringLower(SHA256.HashData(input)),
                    Role = relative is AppPaths.AppExeName or AppPaths.EngineHostExeName ? ClosureMemberRole.ProgramBinary
                        : relative == NativeHostImagePolicy.SqliteMember ? ClosureMemberRole.NativeLibrary
                        : relative.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? ClosureMemberRole.ManagedAssembly : ClosureMemberRole.Resource,
                };
            }
        }
    }
}
