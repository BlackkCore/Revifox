using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Updater;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests (T): distinct Release vs Catalog role envelopes,
/// monotonic floors, same-sequence/same-epoch different-bytes replay refusal, expiry,
/// revocations, clock rollback, key rotation, and isolated development trust anchors.
/// </summary>
public sealed class RoleEnvelopeAndFloorTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-trust02-" + Guid.NewGuid().ToString("N"));

    public RoleEnvelopeAndFloorTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    private static (ECDsa Key, byte[] Spki, string KeyId) NewKey()
    {
        var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = k.ExportSubjectPublicKeyInfo();
        return (k, spki, CatalogCodec.KeyId(spki));
    }

    private static (byte[] Checkpoint, byte[] Outer, byte[] Inner) BuildReleaseBundle(
        ECDsa relKey,
        string catKeyId,
        DateTimeOffset now,
        long cpSeq = 1,
        long epoch = 1,
        string version = "1.1.0",
        long monotonic = 1100,
        string sourceRevision = "044257e",
        string? extraPayloadSalt = null,
        IReadOnlyList<string>? revokedVersions = null,
        IReadOnlyList<string>? revokedInterpreters = null)
    {
        var content = Encoding.UTF8.GetBytes("APP-" + version + (extraPayloadSalt ?? ""));
        var inner = new InnerPayloadManifestV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Version = version,
            MonotonicVersion = monotonic,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
            SourceRevision = sourceRevision,
            RequiredCatalogKeyId = catKeyId,
            MinCatalogVersion = 1,
            MinPolicyEpoch = 1,
            InterpreterVersion = version,
            ClosureMembers =
            [
                new ClosureMemberV1
                {
                    RelativeMember = "Revifox.Engine.Host.exe",
                    ByteLength = content.Length,
                    Sha256 = TrustEnvelopeCodec.DigestHex(content),
                    Role = ClosureMemberRole.ProgramBinary,
                },
            ],
            FeatureSets = [new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = ["Revifox.Engine.Host.exe"] }],
        };
        var innerBytes = TrustSigner.SignInnerManifest(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch, inner);

        var outer = new OuterReleaseRecordV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            ArtifactKind = ReleaseArtifactKind.MsiInstaller,
            Version = version,
            MonotonicVersion = monotonic,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
            SourceRevision = sourceRevision,
            ArtifactName = $"Revifox-{version}-win-x64.msi",
            ArtifactByteLength = 4096,
            ArtifactSha256 = TrustEnvelopeCodec.DigestHex(Encoding.UTF8.GetBytes("MSI-" + version + (extraPayloadSalt ?? ""))),
            InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(innerBytes),
            MinCheckpointSequence = cpSeq,
            MinOsBuild = 22000,
            SupportedFeatures = [InnerPayloadManifestV1.FullFeatureName],
        };
        var outerBytes = TrustSigner.SignOuterRecord(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch, outer);

        var cp = new TrustCheckpointV1
        {
            SchemaVersion = 1,
            Sequence = cpSeq,
            IssuedAtUnix = now.AddMinutes(-5).ToUnixTimeSeconds(),
            ExpiresAtUnix = now.AddDays(21).ToUnixTimeSeconds(),
            MinReleaseVersion = "1.1.0",
            MinReleaseEpoch = epoch,
            MinCatalogEpoch = 1,
            MinCatalogVersion = 1,
            ApprovedVerifiers = [new ApprovedVerifierRecord { Version = "1.1.0", Architecture = TrustArchitecture.X64, ByteLength = 1000, Sha256 = new string('5', 64) }],
            RevokedKeyIds = [],
            RevokedReleaseVersions = revokedVersions ?? [],
            RevokedVerifierSha256s = [],
            RevokedInterpreterVersions = revokedInterpreters ?? [],
        };
        var cpBytes = TrustSigner.SignCheckpoint(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch, cp);
        return (cpBytes, outerBytes, innerBytes);
    }

    [Fact]
    public void ReleaseTrustVerifier_enforces_monotonic_floors_replay_clock_rollback_revocations_and_key_rotation()
    {
        var (relKey1, relSpki1, relId1) = NewKey();
        var (relKey2, relSpki2, relId2) = NewKey();
        var (catKey, _, catId) = NewKey();
        using var _1 = relKey1;
        using var _2 = relKey2;
        using var _3 = catKey;

        var now = DateTimeOffset.UtcNow;
        var initialFloor = new TrustFloorState
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
        };

        // 1. Role confusion: passing the same root key ID for Release and Catalog fails immediately.
        var (cp1, outer1, inner1) = BuildReleaseBundle(relKey1, catId, now);
        var roleClash = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outer1, inner1, initialFloor, relSpki1, catalogRootKeyId: relId1, now,
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(roleClash.Accepted);
        Assert.Equal(TrustVerificationError.RoleMismatch, roleClash.Error);

        // 2. Valid initial release bundle advances floors.
        var ok1 = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outer1, inner1, initialFloor, relSpki1, catId, now,
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture, expectedSourceRevision: "044257e");
        Assert.True(ok1.Accepted, ok1.Reason);
        var floor1 = ok1.UpdatedFloor!;
        Assert.Equal(1, floor1.HighestCheckpointSequence);
        Assert.Equal(1100, floor1.HighestReleaseMonotonic);

        // 3. Same sequence / same monotonic version with DIFFERENT signed bytes is rejected as ReplayDifferentContent.
        var (cpReplay, outerReplay, innerReplay) = BuildReleaseBundle(relKey1, catId, now, cpSeq: 1, epoch: 1, version: "1.1.0", monotonic: 1100, extraPayloadSalt: "tampered");
        var replay = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outerReplay, innerReplay, floor1, relSpki1, catId, now.AddSeconds(10),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(replay.Accepted);
        Assert.Equal(TrustVerificationError.ReplayDifferentContent, replay.Error);

        // 4. Stale/rolled-back clock rejected.
        var rollbackClock = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outer1, inner1, floor1, relSpki1, catId, now.AddMinutes(-15),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(rollbackClock.Accepted);
        Assert.Equal(TrustVerificationError.ClockSkewOrRollback, rollbackClock.Error);

        // 5. Expired checkpoint rejected.
        var expired = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outer1, inner1, floor1, relSpki1, catId, now.AddDays(22),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(expired.Accepted);
        Assert.Equal(TrustVerificationError.Expired, expired.Error);

        // 6. Checkpoint revoking the offered release version fails verification YET returns updated floor preserving the revocation!
        var (cpRev, outerRev, innerRev) = BuildReleaseBundle(relKey1, catId, now.AddMinutes(1), cpSeq: 2, epoch: 1, version: "1.1.1", monotonic: 1101, revokedVersions: ["1.1.1"]);
        var revokedRes = ReleaseTrustVerifier.VerifyReleaseBundle(
            cpRev, outerRev, innerRev, floor1, relSpki1, catId, now.AddMinutes(1),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(revokedRes.Accepted);
        Assert.Equal(TrustVerificationError.KeyRevoked, revokedRes.Error);
        Assert.NotNull(revokedRes.UpdatedFloor);
        Assert.Equal(2, revokedRes.UpdatedFloor!.HighestCheckpointSequence);
        Assert.Contains("1.1.1", revokedRes.UpdatedFloor.RevokedReleaseVersions);

        // 7. Dual-signed key rotation from relKey1 (epoch 1) -> relKey2 (epoch 2).
        var rotRecord = new KeyRotationRecordV1
        {
            SchemaVersion = 1,
            Role = TrustRole.Release,
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            PreviousKeyId = relId1,
            NewKeyId = relId2,
            NewPublicKeySpkiHex = Convert.ToHexStringLower(relSpki2),
            PreviousEpoch = 1,
            NewEpoch = 2,
            NotBeforeUnix = now.ToUnixTimeSeconds(),
            ExpiresAtUnix = now.AddDays(30).ToUnixTimeSeconds(),
        };
        var rotDoc = TrustSigner.DualSignKeyRotation(relKey1, relKey2, rotRecord);
        Assert.True(ReleaseTrustVerifier.TryApplyReleaseKeyRotation(rotDoc, revokedRes.UpdatedFloor, relSpki1, now.AddMinutes(2), out var rotatedFloor, out var rotErr));
        Assert.Equal(TrustVerificationError.None, rotErr);
        Assert.Equal(relId2, rotatedFloor!.ActiveReleaseRootKeyId);
        Assert.Equal(2, rotatedFloor.HighestReleaseEpoch);

        // 8. After rotation, bundle signed by new key at epoch 2 succeeds; bundle signed by old key is refused!
        var (cp2, outer2, inner2) = BuildReleaseBundle(relKey2, catId, now.AddMinutes(3), cpSeq: 3, epoch: 2, version: "1.1.2", monotonic: 1102);
        var ok2 = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp2, outer2, inner2, rotatedFloor, relSpki1, catId, now.AddMinutes(3),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.True(ok2.Accepted, ok2.Reason);

        var oldKeyRejected = ReleaseTrustVerifier.VerifyReleaseBundle(
            cp1, outer1, inner1, ok2.UpdatedFloor!, relSpki1, catId, now.AddMinutes(4),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        Assert.False(oldKeyRejected.Accepted);

        // 9. Persisted floor survives atomic save/load.
        ReleaseTrustVerifier.SaveFloorAtomic(_tempRoot, ok2.UpdatedFloor!);
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(_tempRoot, out var reloaded, out var loadErr), loadErr);
        Assert.Equal(3, reloaded!.HighestCheckpointSequence);
        Assert.Equal("1.1.2", reloaded.HighestReleaseVersion);
        Assert.Equal(relId2, reloaded.ActiveReleaseRootKeyId);
    }

    [Fact]
    public void CatalogRoleVerifier_enforces_catalog_role_separation_floors_and_replay_protection()
    {
        var (catRootKey, catRootSpki, catRootId) = NewKey();
        var (catOnlineKey, catOnlineSpki, catOnlineId) = NewKey();
        var (relRootKey, relRootSpki, relRootId) = NewKey();
        using var _1 = catRootKey;
        using var _2 = catOnlineKey;
        using var _3 = relRootKey;

        var now = DateTimeOffset.UtcNow;
        var kl = new KeyList
        {
            Version = 1,
            CatalogKeyId = catOnlineId,
            CatalogPublicKey = Convert.ToHexStringLower(catOnlineSpki),
            NotBefore = now.AddMinutes(-5).ToUnixTimeSeconds(),
            Expires = now.AddDays(30).ToUnixTimeSeconds(),
        };
        var klEnv = TrustSigner.SignCatalogKeyList(catRootKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, kl);

        var cat = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            Version = 1,
            MinEngineVersion = "1.0.0",
            Entries = [],
        };
        var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(cat));
        var manifest = new Manifest
        {
            Version = 1,
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Artifacts = [new ManifestArtifact { Name = Manifest.CatalogArtifactName, Sha256 = TrustEnvelopeCodec.DigestHex(catBytes) }],
        };
        var mEnv = TrustSigner.SignCatalogManifest(catOnlineKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, manifest);
        var bundle = new RoleSeparatedCatalogBundle(klEnv, mEnv, null, null, new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = catBytes });

        // 1. Valid catalog bundle verified against distinct catalog root passes.
        var ok = CatalogRoleVerifier.Verify(
            bundle, CatalogRoleFloorState.Initial, now, "1.1.0",
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture,
            catRootSpki, releaseRootKeyId: relRootId);
        Assert.True(ok.Accepted, ok.Reason);
        Assert.Equal(1, ok.NextFloor!.HighestManifestVersion);

        // 2. Passing release root key to verify catalog bundle fails.
        var wrongRoot = CatalogRoleVerifier.Verify(
            bundle, CatalogRoleFloorState.Initial, now, "1.1.0",
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture,
            relRootSpki, releaseRootKeyId: relRootId);
        Assert.False(wrongRoot.Accepted);
        Assert.Equal(TrustVerificationError.RoleMismatch, wrongRoot.Error);

        // 3. Passing dev bundle to Production verifier fails with EnvironmentMismatch.
        var wrongEnv = CatalogRoleVerifier.Verify(
            bundle, CatalogRoleFloorState.Initial, now, "1.1.0",
            TrustEnvironment.Production, TrustChannels.ProductionStable,
            catRootSpki, releaseRootKeyId: relRootId);
        Assert.False(wrongEnv.Accepted);
        Assert.Equal(TrustVerificationError.EnvironmentMismatch, wrongEnv.Error);

        // 4. Revoked delegated catalog key fails with KeyRevoked.
        var revoked = CatalogRoleVerifier.Verify(
            bundle, ok.NextFloor, now.AddSeconds(5), "1.1.0",
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture,
            catRootSpki, releaseRootKeyId: relRootId,
            revokedKeyIds: new HashSet<string>(StringComparer.Ordinal) { catOnlineId });
        Assert.False(revoked.Accepted);
        Assert.Equal(TrustVerificationError.KeyRevoked, revoked.Error);

        // 5. Same catalog version with different bytes fails as ReplayDifferentContent.
        var altManifest = manifest with { MinEngineVersion = "1.0.1" };
        var altCat = cat with { MinEngineVersion = "1.0.1" };
        var altCatBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(altCat));
        altManifest = altManifest with { Artifacts = [new ManifestArtifact { Name = Manifest.CatalogArtifactName, Sha256 = TrustEnvelopeCodec.DigestHex(altCatBytes) }] };
        var altMEnv = TrustSigner.SignCatalogManifest(catOnlineKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, altManifest);
        var replayBundle = new RoleSeparatedCatalogBundle(klEnv, altMEnv, null, null, new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = altCatBytes });

        var replay = CatalogRoleVerifier.Verify(
            replayBundle, ok.NextFloor, now.AddSeconds(10), "1.1.0",
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture,
            catRootSpki, releaseRootKeyId: relRootId);
        Assert.False(replay.Accepted);
        Assert.Equal(TrustVerificationError.ReplayDifferentContent, replay.Error);
    }
}
