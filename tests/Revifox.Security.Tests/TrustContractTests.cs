using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests (T): frozen verifier identity, checkpoint, inner/outer release formats,
/// domain-separated role envelopes, dual-signed key rotation, strict dev/prod root separation, and ExperimentV1/OutcomeV1.
/// </summary>
public sealed class TrustContractTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-trust00-" + Guid.NewGuid().ToString("N"));

    public TrustContractTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    private static (ECDsa Key, byte[] Spki, string KeyId) NewP256Key()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();
        return (key, spki, CatalogCodec.KeyId(spki));
    }

    private static TrustCheckpointV1 SampleCheckpoint(string verifierSha, long nowUnix) => new()
    {
        SchemaVersion = TrustCheckpointV1.CurrentSchemaVersion,
        Sequence = 1,
        IssuedAtUnix = nowUnix - 60,
        ExpiresAtUnix = nowUnix + TrustCheckpointV1.MaxLifetimeSeconds - 60,
        MinReleaseVersion = "1.1.0",
        MinReleaseEpoch = 1,
        MinCatalogEpoch = 1,
        MinCatalogVersion = 1,
        ApprovedVerifiers = [new ApprovedVerifierRecord { Version = "1.1.0", Architecture = TrustArchitecture.X64, ByteLength = 1024, Sha256 = verifierSha }],
        RevokedKeyIds = [],
        RevokedReleaseVersions = [],
        RevokedVerifierSha256s = [],
        RevokedInterpreterVersions = [],
    };

    private static InnerPayloadManifestV1 SampleInnerManifest(string catalogKeyId) => new()
    {
        SchemaVersion = InnerPayloadManifestV1.CurrentSchemaVersion,
        Product = InnerPayloadManifestV1.ExpectedProduct,
        Version = "1.1.0",
        MonotonicVersion = 1100,
        Architecture = TrustArchitecture.X64,
        UpgradeCode = "{E47B5B84-9F1C-4B8F-A76D-32D9B84A7101}",
        SourceRevision = "85106de",
        RequiredCatalogKeyId = catalogKeyId,
        MinCatalogVersion = 1,
        MinPolicyEpoch = 1,
        InterpreterVersion = "1.1.0",
        ClosureMembers =
        [
            new ClosureMemberV1 { RelativeMember = "Revifox.App.exe", ByteLength = 4096, Sha256 = new string('a', 64), Role = ClosureMemberRole.ProgramBinary },
            new ClosureMemberV1 { RelativeMember = "Revifox.Engine.Host.exe", ByteLength = 8192, Sha256 = new string('b', 64), Role = ClosureMemberRole.ProgramBinary },
            new ClosureMemberV1 { RelativeMember = "catalog/signed/manifest.json", ByteLength = 512, Sha256 = new string('c', 64), Role = ClosureMemberRole.CatalogAsset },
        ],
        FeatureSets =
        [
            new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = ["Revifox.App.exe", "Revifox.Engine.Host.exe", "catalog/signed/manifest.json"] },
            new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.MinimalHelperFeatureName, MemberNames = ["Revifox.Engine.Host.exe", "catalog/signed/manifest.json"] },
        ],
    };

    [Fact]
    public void Signed_checkpoint_roundtrips_and_enforces_role_environment_and_channel_separation()
    {
        var (relKey, relSpki, relId) = NewP256Key();
        using var relKeyLease = relKey;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cp = SampleCheckpoint(new string('1', 64), now);

        var bytes = TrustSigner.SignCheckpoint(
            relKey,
            TrustEnvironment.Development,
            TrustChannels.DevelopmentFixture,
            epoch: 1,
            cp);

        Assert.True(TrustEnvelopeCodec.TryOpenCheckpoint(
            bytes,
            TrustEnvironment.Development,
            TrustChannels.DevelopmentFixture,
            out var opened,
            out var signingInput,
            out var err));
        Assert.Equal(TrustVerificationError.None, err);
        Assert.NotNull(opened);
        Assert.Equal(relId, opened!.KeyId);
        Assert.True(TrustEnvelopeCodec.VerifySignature(relSpki, signingInput, opened.Signature));

        // Development envelope MUST be rejected when expecting Production environment.
        Assert.False(TrustEnvelopeCodec.TryOpenCheckpoint(
            bytes,
            TrustEnvironment.Production,
            TrustChannels.ProductionStable,
            out _,
            out _,
            out var envErr));
        Assert.Equal(TrustVerificationError.EnvironmentMismatch, envErr);

        // Wrong channel rejected.
        Assert.False(TrustEnvelopeCodec.TryOpenCheckpoint(
            bytes,
            TrustEnvironment.Development,
            "dev-other",
            out _,
            out _,
            out var chanErr));
        Assert.Equal(TrustVerificationError.ChannelMismatch, chanErr);

        // Cross-document/role confusion: Checkpoint envelope cannot decode as CatalogManifest or InnerManifest.
        Assert.False(TrustEnvelopeCodec.TryOpenInnerManifest(
            bytes,
            TrustEnvironment.Development,
            TrustChannels.DevelopmentFixture,
            out _,
            out _,
            out var docErr));
        Assert.NotEqual(TrustVerificationError.None, docErr);

        // Role-document mismatch blocked explicitly.
        Assert.False(TrustEnvelopeCodec.IsExpectedDocumentRole(TrustDocumentType.CheckpointV1, TrustRole.Catalog));
        Assert.False(TrustEnvelopeCodec.IsExpectedDocumentRole(TrustDocumentType.CatalogManifestV1, TrustRole.Release));

        // Non-canonical whitespace / BOM rejected.
        var withSpace = bytes.Concat(Encoding.UTF8.GetBytes(" ")).ToArray();
        Assert.False(TrustEnvelopeCodec.TryOpenCheckpoint(
            withSpace,
            TrustEnvironment.Development,
            TrustChannels.DevelopmentFixture,
            out _,
            out _,
            out var canonErr));
        Assert.Equal(TrustVerificationError.NonCanonical, canonErr);

        var withBom = Encoding.UTF8.Preamble.ToArray().Concat(bytes).ToArray();
        Assert.False(TrustEnvelopeCodec.TryOpenCheckpoint(
            withBom,
            TrustEnvironment.Development,
            TrustChannels.DevelopmentFixture,
            out _,
            out _,
            out var bomErr));
        Assert.Equal(TrustVerificationError.NonCanonical, bomErr);
    }

    [Fact]
    public void Verifier_identity_rejects_github_origin_in_production_and_shared_role_roots()
    {
        var (_, _, relId) = NewP256Key();
        var (_, _, catId) = NewP256Key();

        var validProd = new VerifierIdentityV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Environment = TrustEnvironment.Production,
            Channel = TrustChannels.ProductionStable,
            VerifierVersion = "1.1.0",
            Architecture = TrustArchitecture.X64,
            ByteLength = 256_000,
            VerifierSha256 = new string('f', 64),
            SourceRevision = "85106de",
            ReleaseRootKeyId = relId,
            CatalogRootKeyId = catId,
            CheckpointOrigin = "https://verify.revifox-independent.pages.dev",
        };
        Assert.True(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd, out _));

        // GitHub origin must be refused for production bootstrap.
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { CheckpointOrigin = "https://github.com/revifox" }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { CheckpointOrigin = "https://revifox.github.io" }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { CheckpointOrigin = "https://localhost" }, out _));

        // Identical release and catalog root key IDs must be refused (role separation).
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { CatalogRootKeyId = relId }, out _));

        // Production environment cannot use dev-* channel and vice versa.
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { Channel = TrustChannels.DevelopmentFixture }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateVerifierIdentity(validProd with { Environment = TrustEnvironment.Development, Channel = TrustChannels.ProductionStable }, out _));
    }

    [Fact]
    public void Checkpoint_inner_manifest_and_outer_record_enforce_structural_invariants()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cp = SampleCheckpoint(new string('2', 64), now);
        Assert.True(TrustEnvelopeCodec.ValidateCheckpoint(cp, out _));

        // Checkpoint lifetime > 30 days refused.
        Assert.False(TrustEnvelopeCodec.ValidateCheckpoint(cp with { ExpiresAtUnix = cp.IssuedAtUnix + TrustCheckpointV1.MaxLifetimeSeconds + 1 }, out _));

        var (_, _, catId) = NewP256Key();
        var inner = SampleInnerManifest(catId);
        Assert.True(TrustEnvelopeCodec.ValidateInnerManifest(inner, out _));

        // Path traversal, backslash, and case-insensitive collisions in closure members refused.
        Assert.False(TrustEnvelopeCodec.ValidateInnerManifest(inner with
        {
            ClosureMembers = [new ClosureMemberV1 { RelativeMember = "../evil.dll", ByteLength = 10, Sha256 = new string('a', 64), Role = ClosureMemberRole.NativeLibrary }],
        }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateInnerManifest(inner with
        {
            ClosureMembers = [new ClosureMemberV1 { RelativeMember = @"sub\file.dll", ByteLength = 10, Sha256 = new string('a', 64), Role = ClosureMemberRole.NativeLibrary }],
        }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateInnerManifest(inner with
        {
            ClosureMembers =
            [
                new ClosureMemberV1 { RelativeMember = "App.dll", ByteLength = 10, Sha256 = new string('a', 64), Role = ClosureMemberRole.ManagedAssembly },
                new ClosureMemberV1 { RelativeMember = "app.dll", ByteLength = 10, Sha256 = new string('b', 64), Role = ClosureMemberRole.ManagedAssembly },
            ],
        }, out _));

        // Outer record binds inner manifest hash and enforces Windows 11 minimum build.
        var outer = new OuterReleaseRecordV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            ArtifactKind = ReleaseArtifactKind.MsiInstaller,
            Version = "1.1.0",
            MonotonicVersion = 1100,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = "{E47B5B84-9F1C-4B8F-A76D-32D9B84A7101}",
            SourceRevision = "85106de",
            ArtifactName = "Revifox-1.1.0-win-x64.msi",
            ArtifactByteLength = 10_000_000,
            ArtifactSha256 = new string('d', 64),
            InnerManifestSha256 = TrustEnvelopeCodec.ContentHash(inner),
            MinCheckpointSequence = 1,
            MinOsBuild = 22000,
            SupportedFeatures = [InnerPayloadManifestV1.FullFeatureName, InnerPayloadManifestV1.MinimalHelperFeatureName],
        };
        Assert.True(TrustEnvelopeCodec.ValidateOuterRecord(outer, out _));
        Assert.False(TrustEnvelopeCodec.ValidateOuterRecord(outer with { MinOsBuild = 19045 }, out _));
        Assert.False(TrustEnvelopeCodec.ValidateOuterRecord(outer with { ArtifactName = "Revifox.zip" }, out _));
    }

    [Fact]
    public void Dual_signed_key_rotation_requires_both_outgoing_and_incoming_signatures()
    {
        var (oldKey, oldSpki, oldId) = NewP256Key();
        var (newKey, newSpki, newId) = NewP256Key();
        var (rogueKey, _, _) = NewP256Key();
        using var _1 = oldKey;
        using var _2 = newKey;
        using var _3 = rogueKey;

        var now = DateTimeOffset.UtcNow;
        var record = new KeyRotationRecordV1
        {
            SchemaVersion = 1,
            Role = TrustRole.Release,
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            PreviousKeyId = oldId,
            NewKeyId = newId,
            NewPublicKeySpkiHex = Convert.ToHexStringLower(newSpki),
            PreviousEpoch = 1,
            NewEpoch = 2,
            NotBeforeUnix = now.AddMinutes(-5).ToUnixTimeSeconds(),
            ExpiresAtUnix = now.AddDays(30).ToUnixTimeSeconds(),
        };

        var doc = TrustSigner.DualSignKeyRotation(oldKey, newKey, record);
        Assert.True(TrustEnvelopeCodec.TryVerifyDualSignedKeyRotation(
            doc, oldSpki, TrustRole.Release, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, now,
            out var verified, out var verifiedNewSpki, out var err));
        Assert.Equal(TrustVerificationError.None, err);
        Assert.Equal(newId, verified!.NewKeyId);
        Assert.Equal(newSpki, verifiedNewSpki);

        // Wrong previous trusted key must fail.
        var rogueSpki = rogueKey.ExportSubjectPublicKeyInfo();
        Assert.False(TrustEnvelopeCodec.TryVerifyDualSignedKeyRotation(
            doc, rogueSpki, TrustRole.Release, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, now,
            out _, out _, out var wrongKeyErr));
        Assert.Equal(TrustVerificationError.KeyNotAuthorized, wrongKeyErr);

        // Expired rotation rejected.
        Assert.False(TrustEnvelopeCodec.TryVerifyDualSignedKeyRotation(
            doc, oldSpki, TrustRole.Release, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, now.AddDays(31),
            out _, out _, out var expErr));
        Assert.Equal(TrustVerificationError.Expired, expErr);
    }

    [Fact]
    public void EngineHostTrustConfig_pins_production_roots_and_isolates_dev_overrides()
    {
        var compiled = EngineHostTrustConfig.CompiledProduction();
        Assert.Equal(TrustEnvironment.Production, compiled.Environment);
        Assert.True(EngineHostTrustConfig.ProductionFirstTrustAccepted);
        Assert.True(compiled.IsProductionPrivilegedAdmissionOpen);

        // Write a disk override attempting to claim Production environment.
        var overrideDir = Path.Combine(_tempRoot, "engine");
        Directory.CreateDirectory(overrideDir);
        var (_, devRelSpki, _) = NewP256Key();
        var (_, devCatSpki, _) = NewP256Key();
        var forged = new EngineHostTrustConfig
        {
            Environment = TrustEnvironment.Production,
            Channel = TrustChannels.ProductionStable,
            RootPublicKeyHex = Convert.ToHexStringLower(devCatSpki),
            ReleaseRootPublicKeyHex = Convert.ToHexStringLower(devRelSpki),
            PublisherSha256Thumbprints = [new string('A', 64)],
        };
        File.WriteAllText(
            Path.Combine(overrideDir, EngineHostTrustConfig.FileName),
            JsonSerializer.Serialize(forged, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        // Explicit production call (allowDevelopmentOverride: false) ignores disk file completely.
        var prodLoaded = EngineHostTrustConfig.LoadFromAdminDirectory(new AdminDataDirectory(overrideDir, enforceAdminAcl: false), allowDevelopmentOverride: false);
        Assert.Equal(EngineHostTrustConfig.ProductionRootPublicKeyHex, prodLoaded.RootPublicKeyHex);
        Assert.Equal(EngineHostTrustConfig.ProductionReleaseRootPublicKeyHex, prodLoaded.ReleaseRootPublicKeyHex);
        Assert.DoesNotContain(new string('A', 64), prodLoaded.PublisherSha256Thumbprints);

        // Dev fixture load forces Environment=Development and dev channel, never opening production admission.
        var devLoaded = EngineHostTrustConfig.LoadFromAdminDirectory(new AdminDataDirectory(overrideDir, enforceAdminAcl: false));
        Assert.Equal(TrustEnvironment.Development, devLoaded.Environment);
        Assert.Equal(TrustChannels.DevelopmentFixture, devLoaded.Channel);
        Assert.True(devLoaded.HasDistinctRoleRoots);
        Assert.False(devLoaded.IsProductionPrivilegedAdmissionOpen);
    }

    [Fact]
    public void ExperimentV1_and_OutcomeV1_roundtrip_strictly_and_enforce_measurement_bounds()
    {
        var exp = new ExperimentV1
        {
            SchemaVersion = 1,
            ExperimentId = "exp-startup-001",
            SessionId = "sess-001",
            CreatedAtUnix = 1_790_000_000,
            WorkloadId = "boot.signin-readiness",
            WorkloadVersion = "1.1.0",
            PrimaryEndpoint = "SignInReadinessMs",
            Unit = "ms",
            Direction = ComparisonDirection.LowerIsBetter,
            MinSamplesPerCondition = Comparison.MinSamples,
            PracticalEffectThreshold = 250.0,
            StabilityWindowHours = 24,
            TargetRef = "startup:hkcu-64:DemoApp",
            ReceiptIds = ["batch-1:0"],
            Environment = new ExperimentEnvironmentV1
            {
                OsBuild = 26200,
                Edition = "Pro",
                Architecture = "X64",
                BootType = "ColdBoot",
                PowerSource = "AC",
                UserSidHash = new string('9', 64),
                ServicingPending = false,
            },
            BaselineSamples =
            [
                new ExperimentSampleV1 { ObservedAtUnix = 1_790_000_100, Value = 18200.5, Unit = "ms", BootOrSessionId = "b1" },
                new ExperimentSampleV1 { ObservedAtUnix = 1_790_000_200, Value = 18400.0, Unit = "ms", BootOrSessionId = "b2" },
                new ExperimentSampleV1 { ObservedAtUnix = 1_790_000_300, Value = 18310.0, Unit = "ms", BootOrSessionId = "b3" },
            ],
            PostChangeSamples = [],
            ExcludedObservations = [new ExcludedObservationV1 { ObservedAtUnix = 1_790_000_050, Reason = "Windows Update servicing active", BootOrSessionId = "b0" }],
        };

        var bytes = ExperimentCodec.Serialize(exp);
        Assert.True(ExperimentCodec.TryDeserializeExperiment(bytes, out var parsed, out var err), err);
        Assert.Equal(exp.ExperimentId, parsed!.ExperimentId);

        // Fewer than Comparison.MinSamples rejected.
        Assert.False(ExperimentCodec.Validate(exp with { MinSamplesPerCondition = 2 }, out _));
        // Non-finite value rejected.
        Assert.False(ExperimentCodec.Validate(exp with { PracticalEffectThreshold = double.NaN }, out _));
        // Windows 10 build rejected.
        Assert.False(ExperimentCodec.Validate(exp with { Environment = exp.Environment with { OsBuild = 19045 } }, out _));
        // Mismatched sample unit rejected.
        Assert.False(ExperimentCodec.Validate(exp with
        {
            BaselineSamples = [new ExperimentSampleV1 { ObservedAtUnix = 1_790_000_100, Value = 18.2, Unit = "s" }],
        }, out _));

        // OutcomeV1 keeps State, Stability and Performance independent.
        var outcome = new OutcomeV1
        {
            SchemaVersion = 1,
            ExperimentId = exp.ExperimentId,
            State = ExperimentStateStatus.Applied,
            Stability = ExperimentStabilityStatus.PendingWindow,
            Performance = ExperimentPerformanceStatus.Pending,
            ValidBeforeCount = 3,
            ValidAfterCount = 1,
            ExcludedCount = 1,
            BeforeMedian = 18310.0,
            BeforeSpread = 100.0,
            AttributionVerified = true,
            AdverseSignals = [],
        };
        var outBytes = ExperimentCodec.Serialize(outcome);
        Assert.True(ExperimentCodec.TryDeserializeOutcome(outBytes, out var parsedOut, out var outErr), outErr);
        Assert.Equal(ExperimentStateStatus.Applied, parsedOut!.State);
        Assert.Equal(ExperimentPerformanceStatus.Pending, parsedOut.Performance);
    }
}
