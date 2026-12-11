using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Updater;

/// <summary>
/// <see cref="Recover"/> is an install that may also replace the pinned release or catalog root: the manual answer to a lost or compromised root.
/// Its authority is the same as a first installation (a new verifier and checkpoint the owner checked independently, run by an administrator),
/// and it only ever tightens: every floor and revocation stays, and the replaced root is revoked for good.
/// </summary>
public enum NativeInstallAction { Verify, Check, Install, Repair, Uninstall, Recover }

[SupportedOSPlatform("windows")]
public sealed class ProtectedNativeInstall
{
    public const string LockFileName = "native-install.lock";
    public const string CheckpointFileName = "checkpoint.json";
    public const string ReleaseFileName = "release.json";
    public const string PayloadFileName = "payload.rvfx";
    private const string TrustConfigFileName = "trust-config.json";
    private const string VerifierVersion = "1.1.0";
    /// <summary>Revifox's entry under Windows Settings > Installed apps. Setup writes it; an update only keeps its version current.</summary>
    public const string InstalledAppKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Revifox";

    /// <summary>
    /// The trust profile an installation runs under. Everything a production-shaped installation does is the development path's code, parameterized by this: the signed
    /// envelopes are domain-separated by environment and channel, so a bundle signed for one profile never verifies under the other.
    /// </summary>
    public readonly record struct Profile(TrustEnvironment Environment, string Channel)
    {
        public static Profile Development { get; } = new(TrustEnvironment.Development, TrustChannels.DevelopmentFixture);
        public static Profile Production { get; } = new(TrustEnvironment.Production, TrustChannels.ProductionStable);
    }

    private readonly TrustEnvironment _environment;
    private readonly string _channel;
    private readonly string _install;
    private readonly string _work;
    private readonly string _data;
    private readonly string _engine;
    private readonly bool _protect;
    private readonly NativeInstallStorage _storage;

    internal ProtectedNativeInstall(string install, string work, string data, bool protect) : this(install, work, data, protect, Profile.Development) { }

    internal ProtectedNativeInstall(string install, string work, string data, bool protect, Profile profile)
    {
        _environment = profile.Environment;
        _channel = profile.Channel;
        _install = install;
        _work = work;
        _data = data;
        _engine = Path.Combine(data, AppPaths.EngineSubfolder);
        _protect = protect;
        _storage = new(protect);
    }

    internal Action<string>? AtBoundary { get; set; }

    /// <summary>Asks the installed host (given its folder) to archive a journal that has nothing left to recover; null on success, otherwise the owner-facing reason.</summary>
    internal Func<string, string?>? RetireSettledJournal { get; init; }

    /// <summary>An update continues an existing protected installation under the profile it already has and never creates one. Its authority is the signed checkpoint chain and the persisted floors, not a pinned hash.</summary>
    internal bool UpdateOnly { get; init; }

    public const string UpdaterFolder = "updater";
    public const string IncomingFolder = "incoming";
    private const string StagedFolder = "incoming.new";
    public const string ResumeToken = "--resume";
    private static readonly string[] BundleFileNames = [CheckpointFileName, ReleaseFileName, NativeInstallPayload.ManifestName, PayloadFileName];

    public static InstallAdmissionRecord RunDevelopment(NativeInstallAction action, string feature, string bundlePath,
        string checkpointSha256, byte[] releaseRoot, byte[] catalogRoot, Action<string>? interrupt = null) =>
        RunProtected(Profile.Development, action, feature, bundlePath, checkpointSha256, releaseRoot, catalogRoot, interrupt);

    /// <summary>The production-shaped entry: the same protected transaction under the Production environment and the stable channel. The roots are whatever this verifier build pins.</summary>
    public static InstallAdmissionRecord RunProduction(NativeInstallAction action, string feature, string bundlePath,
        string checkpointSha256, byte[] releaseRoot, byte[] catalogRoot) =>
        RunProtected(Profile.Production, action, feature, bundlePath, checkpointSha256, releaseRoot, catalogRoot, null);

    /// <summary>
    /// The in-app update: the installed verifier copy applies a newly downloaded bundle. The user-writable source is only transport: its four files are copied into the
    /// admin-only updater folder through held handles, then verified there against the compiled roots and the persisted floors. <see cref="ResumeToken"/> reuses the copy of an interrupted update.
    /// </summary>
    public static InstallAdmissionRecord RunProductionUpdate(string sourceDirectory, byte[] releaseRoot, byte[] catalogRoot) =>
        RunProtected(Profile.Production, NativeInstallAction.Install, InnerPayloadManifestV1.FullFeatureName, sourceDirectory, "", releaseRoot, catalogRoot, null, update: true);

    internal static string StageUpdateInput(string source, string engine, NativeInstallStorage storage)
    {
        var updater = Path.Combine(engine, UpdaterFolder);
        var incoming = Path.Combine(updater, IncomingFolder);
        storage.DirectoryAt(updater, AclProfile.AdminOnlyEngine);
        if (source == ResumeToken)
        {
            // A killed process leaves its copy in the staging folder (settling is the last step); it is as untrusted as any input and is verified in full before use.
            var killed = Path.Combine(updater, StagedFolder);
            var resume = Directory.Exists(incoming) ? incoming : Directory.Exists(killed) ? killed : throw new InvalidDataException("There is no interrupted update to resume.");
            storage.DirectoryAt(resume, AclProfile.AdminOnlyEngine);
            return resume;
        }
        var from = Path.GetFullPath(source);
        NativeInstallStorage.RequireLinkFreePath(from);
        if (!Directory.Exists(from)) throw new DirectoryNotFoundException("The update folder does not exist.");
        var names = Directory.EnumerateFileSystemEntries(from).Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!names.SetEquals(BundleFileNames)) throw new InvalidDataException("The update folder must hold exactly the four signed bundle files.");
        // A new copy never replaces the interrupted transaction's copy until it has committed: that copy is the only thing it can resume from. Leftovers nothing depends on are dropped.
        SettleUpdateCopies(engine, committed: false);
        var staged = Path.Combine(updater, StagedFolder);
        RemoveIncoming(staged);
        storage.DirectoryAt(staged, AclProfile.AdminOnlyEngine);
        foreach (var name in BundleFileNames)
        {
            var limit = name == PayloadFileName ? TrustEnvelopeCodec.MaxArtifactBytes : TrustEnvelopeCodec.MaxEnvelopeBytes;
            // The source is user-writable: one held handle denies writers while it is copied; what is copied is then authenticated by signature, so this is transport only.
            using var input = new FileStream(Path.Combine(from, name), FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length > limit || (File.GetAttributes(input.Name) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("An update file is too large or is a link.");
            using var output = storage.Create(Path.Combine(staged, name));
            input.CopyTo(output);
        }
        return staged;
    }

    // Only a Pending admission depends on a protected copy. A refused or abandoned copy must not survive: resume would prefer it over a later, good one.
    private static bool TransactionPending(string engine)
    {
        // shortcut: read outside the install lock and the storage size cap (the folder is admin-only; the worst case is a refused update), reuse ReadOptional under the lock if that changes.
        var path = Path.Combine(engine, InstallAdmissionRecord.FileName);
        if (!File.Exists(path)) return false;
        try
        {
            using var admission = JsonDocument.Parse(File.ReadAllBytes(path));
            return admission.RootElement.TryGetProperty("stage", out var stage) && stage.GetString() == nameof(InstallAdmissionStage.Pending);
        }
        catch (Exception e) when (e is IOException or JsonException or InvalidOperationException) { return true; }   // unreadable: keep the copy
    }

    private static void SettleUpdateCopies(string engine, bool committed)
    {
        var updater = Path.Combine(engine, UpdaterFolder);
        var incoming = Path.Combine(updater, IncomingFolder);
        var staged = Path.Combine(updater, StagedFolder);
        if (committed || !TransactionPending(engine)) { RemoveIncoming(incoming); RemoveIncoming(staged); }
        else if (Directory.Exists(staged))
        {
            if (Directory.Exists(incoming)) RemoveIncoming(staged);
            else NativeInstallStorage.Move(staged, incoming);
        }
    }

    private static void RemoveIncoming(string incoming)
    {
        if (!Directory.Exists(incoming)) return;
        NativeInstallStorage.RequireLinkFreePath(incoming);
        Directory.Delete(incoming, recursive: true);
    }

    private static void PersistUpdater(string engine, string verifier, byte[] image, NativeInstallStorage storage)
    {
        var folder = Path.Combine(engine, UpdaterFolder);
        storage.DirectoryAt(folder, AclProfile.AdminOnlyEngine);
        var target = Path.Combine(folder, Path.GetFileName(verifier));
        if (!target.Equals(verifier, StringComparison.OrdinalIgnoreCase)) storage.AtomicWrite(target, image);
    }

    private static InstallAdmissionRecord RunProtected(Profile profile, NativeInstallAction action, string feature, string bundlePath,
        string checkpointSha256, byte[] releaseRoot, byte[] catalogRoot, Action<string>? interrupt, bool update = false)
    {
        if (!DirectoryAclGuard.IsCurrentProcessAdministrator() || !PreMainActivationGuard.AuditEnvironment().IsSafe)
            throw new UnauthorizedAccessException("Use an already elevated trusted guest administrator console with a clean environment.");
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
            throw new PlatformNotSupportedException("Native installation requires Windows 11.");
        var architecture = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 when RuntimeInformation.OSArchitecture == Architecture.X64 => TrustArchitecture.X64,
            Architecture.Arm64 when RuntimeInformation.OSArchitecture == Architecture.Arm64 => TrustArchitecture.Arm64,
            _ => throw new PlatformNotSupportedException("Use the verifier built for the native guest architecture."),
        };
        var install = AppPaths.DefaultInstallRoot;
        var work = install + (profile.Environment == TrustEnvironment.Development ? ".LabSetup" : ".Setup");
        var data = AppPaths.DefaultProgramDataRoot;
        var verifier = Environment.ProcessPath ?? throw new InvalidOperationException("Verifier image path unavailable.");
        var storage = new NativeInstallStorage(true);
        if (InstallDestinationPolicy.CheckProtectedMachineData(data) is { } problem) throw new UnauthorizedAccessException(problem);
        RequireNtfs(data);
        // An installed updater copy runs from the protected machine-data folder; a bootstrap verifier runs from its own protected folder elsewhere.
        RequireProtectedNtfsLocation(Path.GetDirectoryName(verifier)!, machineData: update && AppPaths.IsPathUnderRoot(Path.GetDirectoryName(verifier)!, data));
        string input;
        if (update)
        {
            // Update continues an existing protected installation only: the machine folder must already exist and be admin-only.
            RequireAdminOnlyExisting(Path.Combine(data, AppPaths.EngineSubfolder));
            input = StageUpdateInput(bundlePath, Path.Combine(data, AppPaths.EngineSubfolder), storage);
            checkpointSha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Path.Combine(input, CheckpointFileName))));
        }
        else input = Path.GetFullPath(bundlePath);
        RequireProtectedNtfsLocation(install);
        RequireProtectedNtfsLocation(work);
        RequireProtectedNtfsLocation(input, machineData: update);
        if (input.Equals(install, StringComparison.OrdinalIgnoreCase) || input.Equals(work, StringComparison.OrdinalIgnoreCase)
            || AppPaths.IsPathUnderRoot(input, install) || AppPaths.IsPathUnderRoot(input, work))
            throw new UnauthorizedAccessException("Use a separate, protected bootstrap directory for bundle input.");
        RequireAdminOnlyExisting(Path.GetDirectoryName(verifier)!);
        RequireAdminOnlyExisting(input);
        using var verifierFile = storage.Read(verifier, TrustEnvelopeCodec.MaxArtifactBytes);
        InstallAdmissionRecord record;
        try
        {
            // A running Revifox keeps its files mapped and its engine holds the install lock: wait before anything is changed.
            if (action is not (NativeInstallAction.Verify or NativeInstallAction.Check) && !WaitUntilClosed(install, data, TimeSpan.FromMinutes(2)))
                throw new InvalidDataException("Revifox is still open. Close every Revifox window and run this again; nothing was changed.");
            record = new ProtectedNativeInstall(install, work, data, protect: true, profile) { AtBoundary = interrupt, UpdateOnly = update, RetireSettledJournal = AskHostToRetireJournal }.Run(
                action, feature, input, checkpointSha256, releaseRoot, catalogRoot, architecture,
                Convert.ToHexStringLower(SHA256.HashData(verifierFile)), verifierFile.Length, Environment.OSVersion.Version.Build, DateTimeOffset.UtcNow);
        }
        catch
        {
            if (update) SettleUpdateCopies(Path.Combine(data, AppPaths.EngineSubfolder), committed: false);
            throw;
        }
        if (profile.Environment == TrustEnvironment.Production && record.Stage == InstallAdmissionStage.Committed)
        {
            // The admitted verifier keeps a protected copy: it is what a later in-app update runs, and only a signed checkpoint that approves its hash lets it.
            verifierFile.Position = 0;
            var image = new byte[verifierFile.Length];
            verifierFile.ReadExactly(image);
            PersistUpdater(Path.Combine(data, AppPaths.EngineSubfolder), verifier, image, storage);
            if (update) SettleUpdateCopies(Path.Combine(data, AppPaths.EngineSubfolder), committed: true);
            using var installedApp = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(InstalledAppKey, writable: true);
            installedApp?.SetValue("DisplayVersion", record.ReleaseVersion);
        }
        return record;
    }

    /// <summary>
    /// Removal from Windows Settings. It needs no signed checkpoint, so it works offline and years after the release: what may be deleted is decided by the
    /// admin-only admission record and the installed manifest, still checked against the compiled release root. Floors, revocations and records stay.
    /// </summary>
    public static InstallAdmissionRecord RunProductionRemoval(byte[] releaseRoot)
    {
        if (!DirectoryAclGuard.IsCurrentProcessAdministrator() || !PreMainActivationGuard.AuditEnvironment().IsSafe)
            throw new UnauthorizedAccessException("Use an already elevated trusted guest administrator console with a clean environment.");
        var install = AppPaths.DefaultInstallRoot;
        var work = install + ".Setup";
        var data = AppPaths.DefaultProgramDataRoot;
        var folder = Path.GetDirectoryName(Environment.ProcessPath ?? throw new InvalidOperationException("Verifier image path unavailable."))!;
        if (InstallDestinationPolicy.CheckProtectedMachineData(data) is { } problem) throw new UnauthorizedAccessException(problem);
        RequireNtfs(data);
        RequireProtectedNtfsLocation(folder);
        RequireProtectedNtfsLocation(install);
        RequireProtectedNtfsLocation(work);
        RequireAdminOnlyExisting(folder);
        if (!WaitUntilClosed(install, data, TimeSpan.FromMinutes(2)))
            throw new InvalidDataException("Revifox is still open. Close every Revifox window and run this again; nothing was changed.");
        return new ProtectedNativeInstall(install, work, data, protect: true, Profile.Production) { RetireSettledJournal = AskHostToRetireJournal }.Remove(releaseRoot);
    }

    internal InstallAdmissionRecord Remove(byte[] releaseRoot, bool asked = false, string? kept = null)
    {
        using var releaseKey = ECDsa.Create();
        ValidateRoot(releaseKey, releaseRoot);
        var admissionPath = Path.Combine(_engine, InstallAdmissionRecord.FileName);
        if (!File.Exists(admissionPath)) throw new InvalidDataException("Revifox is not installed.");
        if (_protect) RequireAdminOnlyExisting(_engine);
        using var writer = _storage.AcquireWriter(Path.Combine(_engine, LockFileName));
        var previous = ReadOptional(admissionPath, UpdaterJsonContext.Default.InstallAdmissionRecord)
            ?? throw new InvalidDataException("Revifox is not installed.");
        var floor = ReadOptional(Path.Combine(_engine, TrustFloorState.FileName), UpdaterJsonContext.Default.TrustFloorState)
            ?? throw new InvalidDataException("The protected installation is missing its trust floor.");
        if (previous.SchemaVersion != InstallAdmissionRecord.CurrentSchemaVersion || previous.ArtifactKind != ReleaseArtifactKind.NativeInstallPayload
            || previous.Environment != _environment || previous.Channel != _channel
            || !previous.InstallDirectory.Equals(_install, StringComparison.OrdinalIgnoreCase)
            || floor.ActiveReleaseRootKeyId != CatalogCodec.KeyId(releaseRoot))
            throw new InvalidDataException("The existing admission belongs to a different installation or trust environment.");
        if (previous.Stage == InstallAdmissionStage.Removed) return previous;
        if (previous.Stage == InstallAdmissionStage.Pending)
            throw new InvalidDataException("An installation did not finish. Run the setup again, then uninstall.");

        // A removal already under way has moved the folder; only a folder still in place is checked and moved.
        byte[]? manifest = null;
        IReadOnlyDictionary<string, ClosureMemberV1>? members = null;
        if (Directory.Exists(_install))
        {
            manifest = _storage.ReadBytes(Path.Combine(_install, NativeInstallPayload.ManifestName), TrustEnvelopeCodec.MaxEnvelopeBytes, readableByUsers: true);
            if (TrustEnvelopeCodec.DigestHex(manifest) != previous.InnerManifestSha256
                || !TrustEnvelopeCodec.TryOpenInnerManifest(manifest, _environment, _channel, out var envelope, out var input, out _)
                || envelope is null || envelope.KeyId != CatalogCodec.KeyId(releaseRoot)
                || !TrustEnvelopeCodec.VerifySignature(releaseRoot, input, envelope.Signature)
                || !TrustEnvelopeCodec.ValidateInnerManifest(envelope.Payload, out _))
                throw new InvalidDataException("The installed files do not match what was installed. Run the setup again to repair, then uninstall.");
            members = NativeInstallPayload.Select(envelope.Payload, previous.FeatureName, previous.PackageByteLength);
            VerifyTree(_install, manifest, members, previous.Architecture);
        }

        if (HasJournalArtifacts())
        {
            if (!asked && previous.Stage == InstallAdmissionStage.Committed && manifest is not null && RetireSettledJournal is { } retire)
            {
                // The host holds this lock shared while it runs, so it is let go for the question; everything is checked again afterwards.
                writer.Dispose();
                return Remove(releaseRoot, asked: true, kept: retire(_install));
            }
            throw new InvalidDataException(kept ?? "Retain the recovery decoder while machine journal artifacts exist.");
        }

        _storage.DirectoryAt(_work, AclProfile.AdminOnlyEngine);
        var retired = Path.Combine(_work, "retired");
        if (previous.Stage != InstallAdmissionStage.Removing) Save(previous with { Stage = InstallAdmissionStage.Removing });
        if (Directory.Exists(_install))
        {
            RemoveTree(retired);
            NativeInstallStorage.Move(_install, retired);
        }
        AtBoundary?.Invoke("removed-files");
        RequireRetiredImagesUnmapped(retired);
        RemoveTree(retired);
        RemoveSharedExport();
        var removed = previous with { Stage = InstallAdmissionStage.Removed };
        Save(removed);
        return removed;

        void Save(InstallAdmissionRecord record) => _storage.AtomicWrite(admissionPath,
            JsonSerializer.SerializeToUtf8Bytes(record, UpdaterJsonContext.Default.InstallAdmissionRecord));
    }

    internal InstallAdmissionRecord Run(NativeInstallAction action, string feature, string bundlePath, string checkpointSha256,
        byte[] releaseRoot, byte[] catalogRoot, TrustArchitecture architecture, string verifierHash, long verifierLength, int osBuild,
        DateTimeOffset now, bool asked = false, string? kept = null)
    {
        if (!Enum.IsDefined(action) || !TrustEnvelopeCodec.IsSha256Hex(checkpointSha256))
            throw new ArgumentException("Supply a supported action and the independently pinned checkpoint SHA-256.");

        using var releaseKey = ECDsa.Create();
        using var catalogKey = ECDsa.Create();
        ValidateRoot(releaseKey, releaseRoot);
        ValidateRoot(catalogKey, catalogRoot);
        if (releaseRoot.AsSpan().SequenceEqual(catalogRoot)) throw new CryptographicException("Release and catalog roots must be distinct.");

        var checkpointBytes = ReadEnvelope(bundlePath, CheckpointFileName);
        var outerBytes = ReadEnvelope(bundlePath, ReleaseFileName);
        var innerBytes = ReadEnvelope(bundlePath, NativeInstallPayload.ManifestName);
        if (!string.Equals(TrustEnvelopeCodec.DigestHex(checkpointBytes), checkpointSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Checkpoint bytes differ from the independently pinned checkpoint.");

        var floorPath = Path.Combine(_engine, TrustFloorState.FileName);
        var admissionPath = Path.Combine(_engine, InstallAdmissionRecord.FileName);
        var catalogRootId = CatalogCodec.KeyId(catalogRoot);
        var releaseRootId = CatalogCodec.KeyId(releaseRoot);
        var floor = new TrustFloorState { Environment = _environment, Channel = _channel, NativeCatalogRootKeyId = catalogRootId };
        var recovering = false;
        if (action == NativeInstallAction.Verify)
            return VerifyAndDescribe(floor, out _, out _, out _);

        var checking = action == NativeInstallAction.Check;
        if (checking)
        {
            if (_protect && (!DirectoryAclGuard.VerifyDirectorySecurity(_data, AclProfile.ExportReadOnly).IsCompliant
                || !DirectoryAclGuard.IsOwnedByAdministrators(_data))) throw new UnauthorizedAccessException("Machine data directory is unsafe.");
            if (_protect) RequireAdminOnlyExisting(_engine);
        }
        else
        {
            // Verify the identity and profile before creating machine state. Persisted floors are checked again under the writer.
            if (!Directory.Exists(_engine)) _ = VerifyAndDescribe(floor, out _, out _, out _);
            _storage.DirectoryAt(_data, AclProfile.ExportReadOnly);
            _storage.DirectoryAt(_engine, AclProfile.AdminOnlyEngine);
        }
        var lockPath = Path.Combine(_engine, LockFileName);
        using var writer = checking ? _storage.Read(lockPath, 0) : _storage.AcquireWriter(lockPath);
        var previous = ReadOptional(admissionPath, UpdaterJsonContext.Default.InstallAdmissionRecord);
        var persistedFloor = ReadOptional(floorPath, UpdaterJsonContext.Default.TrustFloorState);
        if (persistedFloor is not null)
        {
            if (persistedFloor.SchemaVersion != TrustFloorState.CurrentSchemaVersion || persistedFloor.ActiveReleaseRootPublicKeyHex.Length != 0)
                throw new InvalidDataException("Native installation trust state is incompatible with this verifier.");
            floor = persistedFloor;
            if (persistedFloor.ActiveReleaseRootKeyId != releaseRootId || persistedFloor.NativeCatalogRootKeyId != catalogRootId)
            {
                if (action != NativeInstallAction.Recover)
                    throw new InvalidDataException("Native installation trust state is incompatible with the independently pinned roots. Only the documented recovery replaces them.");
                floor = ReplaceRoots(persistedFloor, releaseRootId, catalogRootId);
                recovering = true;
            }
        }
        else if (action == NativeInstallAction.Recover) throw new InvalidDataException("There is no installation to recover; install instead.");
        if (previous is not null && persistedFloor is null)
            throw new InvalidDataException("The protected installation is missing its trust floor.");
        if (previous is null && Directory.Exists(_install))
            throw new InvalidDataException("A pre-existing installation requires separately authorized migration.");
        if (UpdateOnly)
        {
            if (previous is null || previous.Stage == InstallAdmissionStage.Removed || previous.Stage == InstallAdmissionStage.Removing || action != NativeInstallAction.Install)
                throw new InvalidDataException("An update needs an existing installation; use the verified setup to install.");
            feature = previous.FeatureName;
        }
        if (previous is not null && (previous.SchemaVersion != InstallAdmissionRecord.CurrentSchemaVersion
            || previous.ArtifactKind != ReleaseArtifactKind.NativeInstallPayload || previous.Environment != _environment
            || previous.Channel != _channel || !previous.InstallDirectory.Equals(_install, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("The existing admission belongs to a different installation architecture or trust environment.");

        // Keep independently authenticated revocations even when the candidate cannot be installed.
        // Candidate release floors advance only once the exact staged tree and pending transaction exist.
        // A recovery changes the persisted roots only together with the pending transaction, never before it.
        if (!checking && !recovering && ReleaseTrustVerifier.VerifyReleaseBundle(checkpointBytes, [], [], floor,
                releaseRoot, catalogRootId, now, _environment, _channel).UpdatedFloor is { } checkpointFloor)
            SaveFloor(checkpointFloor);
        var candidate = VerifyAndDescribe(floor, out var updated, out var inner, out var selected);
        var samePackage = previous?.PackageSha256 == candidate.PackageSha256 && previous.InnerManifestSha256 == candidate.InnerManifestSha256;
        var sameProfile = samePackage && previous!.FeatureName == feature;
        if (checking)
        {
            if (!sameProfile || previous!.Stage != InstallAdmissionStage.Committed)
                throw new InvalidDataException("There is no matching committed native installation.");
            VerifyTree(_install, innerBytes, selected, architecture);
            return previous;
        }
        // Recovery may replace an unfinished installation (its release can no longer be signed for); a removal under way is finished first.
        if (previous?.Stage is InstallAdmissionStage.Pending or InstallAdmissionStage.Removing
            && !(recovering && previous.Stage == InstallAdmissionStage.Pending)
            && (!sameProfile || (previous.Stage == InstallAdmissionStage.Removing) != (action == NativeInstallAction.Uninstall)))
            throw new InvalidDataException("Resume the protected transaction with its original signed payload, profile and lifecycle action.");
        if (action is NativeInstallAction.Repair or NativeInstallAction.Uninstall && (!sameProfile || previous!.Stage == InstallAdmissionStage.Removed))
            throw new InvalidDataException("Repair or removal requires the exact admitted payload and profile.");
        var hasJournal = HasJournalArtifacts();
        if (hasJournal && !asked && action == NativeInstallAction.Uninstall && previous!.Stage == InstallAdmissionStage.Committed && RetireSettledJournal is { } retire)
        {
            // Only the installed host can say whether anything is left to recover, and only an intact installation is asked.
            VerifyTree(_install, innerBytes, selected, architecture);
            // The host holds this lock shared while it runs, so it is let go for the question; everything is checked again under it afterwards.
            writer.Dispose();
            return Run(action, feature, bundlePath, checkpointSha256, releaseRoot, catalogRoot, architecture, verifierHash, verifierLength, osBuild, now,
                asked: true, kept: retire(_install));
        }
        // With no installation at all, the journal is what an earlier (legacy) installation left behind: a decoder that declares its format only adds a reader.
        if (hasJournal && (action == NativeInstallAction.Uninstall || !samePackage && (previous is null
            ? inner.JournalDecoderVersion is null
            : previous.Stage != InstallAdmissionStage.Committed || !PreservesDecoder(previous, inner, releaseRoot, recovering))))
            throw new InvalidDataException(kept ?? "Retain the recovery decoder while machine journal artifacts exist.");

        _storage.DirectoryAt(_work, AclProfile.AdminOnlyEngine);
        var stage = Path.Combine(_work, "stage");
        var retired = Path.Combine(_work, "retired");
        if (action == NativeInstallAction.Uninstall)
        {
            if (previous!.Stage != InstallAdmissionStage.Removing)
            {
                VerifyTree(_install, innerBytes, selected, architecture);
                SaveAdmission(candidate with { Stage = InstallAdmissionStage.Removing });
            }
            if (Directory.Exists(_install))
            {
                VerifyTree(_install, innerBytes, selected, architecture);
                RemoveTree(retired);
                NativeInstallStorage.Move(_install, retired);
            }
            AtBoundary?.Invoke("removed-files");
            RequireRetiredImagesUnmapped(retired);
            RemoveTree(retired);
            RemoveSharedExport();
            var removed = candidate with { Stage = InstallAdmissionStage.Removed };
            SaveAdmission(removed);
            return removed;
        }

        using var payload = OpenExactPayload(bundlePath, candidate);
        if (!PreMainActivationGuard.TryGetFileIdentity(payload.SafeFileHandle, out var payloadId, out _))
            throw new InvalidDataException("Native payload file object identity could not be recorded.");
        candidate = candidate with { StagedVolumeSerial = payloadId.VolumeSerialNumber,
            StagedFileIndexHigh = payloadId.FileIndexHigh, StagedFileIndexLow = payloadId.FileIndexLow };
        if (previous?.Stage != InstallAdmissionStage.Pending || !TreeMatches(_install, innerBytes, selected, architecture))
        {
            RemoveTree(stage);
            _storage.DirectoryAt(stage, AclProfile.InstallDirectory);
            NativeInstallPayload.Extract(payload, inner, selected, relative =>
            {
                var target = Path.Combine(stage, relative);
                var parent = Path.GetDirectoryName(target)!;
                var stageMemberParent = stage;
                foreach (var part in Path.GetRelativePath(stage, parent).Split(Path.DirectorySeparatorChar))
                {
                    if (part == ".") continue;
                    stageMemberParent = Path.Combine(stageMemberParent, part);
                    _storage.DirectoryAt(stageMemberParent, AclProfile.InstallDirectory);
                }
                return _storage.Create(target, readableByUsers: true);
            });
            _storage.AtomicWrite(Path.Combine(stage, NativeInstallPayload.ManifestName), innerBytes, readableByUsers: true);
            VerifyTree(stage, innerBytes, selected, architecture);
            SaveAdmission(candidate);
            SaveFloor(updated);
            AtBoundary?.Invoke("pending");
            if (Directory.Exists(_install))
            {
                if (!recovering && previous?.Stage == InstallAdmissionStage.Pending && Directory.Exists(retired))
                    throw new InvalidDataException("Interrupted installation has an unexpected destination. Keep the retired release for review.");
                RemoveTree(retired);
                AuditExistingTree(_install);
                NativeInstallStorage.Move(_install, retired);
                AtBoundary?.Invoke("retired");
            }
            RequireRetiredImagesUnmapped(retired);
            NativeInstallStorage.Move(stage, _install);
            AtBoundary?.Invoke("published");
        }

        VerifyTree(_install, innerBytes, selected, architecture);
        if (previous?.Stage == InstallAdmissionStage.Pending)
            SaveFloor(updated);
        _storage.DirectoryAt(Path.Combine(_data, AppPaths.MeasurementsSubfolder), AclProfile.MeasurementsShared);
        _storage.DirectoryAt(Path.Combine(_data, AppPaths.ExportSubfolder), AclProfile.ExportReadOnly);
        // A production installation writes NO trust file: the host takes its roots from its own compiled pins, never from disk.
        if (_environment == TrustEnvironment.Development) WriteDevelopmentTrust(releaseRoot, catalogRoot);
        RemoveSharedExport();
        var committed = candidate with { Stage = InstallAdmissionStage.Committed };
        SaveAdmission(committed);
        RemoveTree(stage);
        RemoveTree(retired);
        return committed;

        InstallAdmissionRecord VerifyAndDescribe(TrustFloorState trust, out TrustFloorState finalFloor,
            out InnerPayloadManifestV1 manifest, out IReadOnlyDictionary<string, ClosureMemberV1> members)
        {
            var verified = ReleaseTrustVerifier.VerifyReleaseBundle(checkpointBytes, outerBytes, innerBytes, trust,
                releaseRoot, catalogRootId, now, _environment, _channel);
            if (!verified.Accepted || verified.Checkpoint is not { } checkpoint || verified.OuterRecord is not { } outer
                || verified.InnerManifest is not { } signedManifest || verified.UpdatedFloor is not { } newFloor)
                throw new InvalidDataException(verified.Reason);
            if (!checkpoint.ApprovedVerifiers.Any(v => v.Version == VerifierVersion && v.Architecture == architecture
                && v.Sha256 == verifierHash && v.ByteLength == verifierLength) || newFloor.RevokedVerifierSha256s.Contains(verifierHash))
                throw new InvalidDataException("The signed checkpoint does not approve this verifier build.");
            if (outer.ArtifactKind != ReleaseArtifactKind.NativeInstallPayload || outer.ArtifactName != PayloadFileName
                || outer.Architecture != architecture || outer.MinOsBuild > osBuild || !outer.SupportedFeatures.Contains(feature)
                || !outer.SupportedFeatures.ToHashSet(StringComparer.Ordinal).SetEquals(signedManifest.FeatureSets.Select(f => f.FeatureName))
                || Guid.Parse(outer.UpgradeCode) != Guid.Parse(AppUpdateManager.DefaultUpgradeCode)
                || Guid.Parse(signedManifest.UpgradeCode) != Guid.Parse(outer.UpgradeCode))
                throw new InvalidDataException("The signed release does not match the native payload, product, profile or Windows tuple.");
            manifest = signedManifest;
            finalFloor = newFloor;
            members = NativeInstallPayload.Select(manifest, feature, outer.ArtifactByteLength);
            var record = new InstallAdmissionRecord
            {
                SchemaVersion = InstallAdmissionRecord.CurrentSchemaVersion, Stage = InstallAdmissionStage.Pending,
                ArtifactKind = outer.ArtifactKind, Environment = _environment, Channel = _channel, ReleaseVersion = outer.Version,
                MonotonicVersion = outer.MonotonicVersion, ReleaseEpoch = newFloor.HighestReleaseEpoch, Architecture = architecture,
                FeatureName = feature, InstallDirectory = _install, PackageSha256 = outer.ArtifactSha256,
                PackageByteLength = outer.ArtifactByteLength, InnerManifestSha256 = outer.InnerManifestSha256,
                StagedVolumeSerial = 0, StagedFileIndexHigh = 0, StagedFileIndexLow = 0, InterpreterVersion = manifest.InterpreterVersion,
                RequiredCatalogKeyId = manifest.RequiredCatalogKeyId, MinCatalogVersion = manifest.MinCatalogVersion,
                MinPolicyEpoch = manifest.MinPolicyEpoch, UpdatedAtUnix = now.ToUnixTimeSeconds(),
            };
            if (action == NativeInstallAction.Verify)
            {
                using var file = OpenExactPayload(bundlePath, record);
                NativeInstallPayload.VerifyActivationMembers(file, manifest);
                NativeInstallPayload.Extract(file, manifest, members, _ => Stream.Null);
            }
            return record;
        }

        void SaveAdmission(InstallAdmissionRecord record) => _storage.AtomicWrite(admissionPath,
            JsonSerializer.SerializeToUtf8Bytes(record, UpdaterJsonContext.Default.InstallAdmissionRecord));
        void SaveFloor(TrustFloorState state) => _storage.AtomicWrite(floorPath,
            JsonSerializer.SerializeToUtf8Bytes(state, UpdaterJsonContext.Default.TrustFloorState));
    }

    // The history summary every account can read. Earlier releases put other accounts' changes in it; it is derived, so it is dropped and the host writes a new one.
    private void RemoveSharedExport()
    {
        var export = Path.Combine(_data, AppPaths.ExportSubfolder);
        if (!Directory.Exists(export)) return;
        NativeInstallStorage.RequireLinkFreePath(export);
        File.Delete(Path.Combine(export, AppPaths.AppliedChangesFileName));
        File.Delete(Path.Combine(export, AppPaths.AppliedChangesFileName + ".tmp"));
    }

    private byte[] ReadEnvelope(string bundle, string name) => _storage.ReadBytes(Path.Combine(bundle, name), TrustEnvelopeCodec.MaxEnvelopeBytes);

    private FileStream OpenExactPayload(string bundle, InstallAdmissionRecord record)
    {
        var file = _storage.Read(Path.Combine(bundle, PayloadFileName), TrustEnvelopeCodec.MaxArtifactBytes);
        try
        {
            if (file.Length != record.PackageByteLength || Convert.ToHexStringLower(SHA256.HashData(file)) != record.PackageSha256)
                throw new InvalidDataException("Native payload bytes differ from the signed release.");
            file.Position = 0;
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private T? ReadOptional<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type) where T : class =>
        File.Exists(path) ? JsonSerializer.Deserialize(_storage.ReadBytes(path, TrustEnvelopeCodec.MaxEnvelopeBytes), type)
            ?? throw new InvalidDataException("Protected installation metadata is empty.") : null;

    internal static bool WaitUntilClosed(string install, string data, TimeSpan limit)
    {
        string[] held = [Path.Combine(data, AppPaths.EngineSubfolder, LockFileName), Path.Combine(install, AppPaths.EngineHostExeName), Path.Combine(install, AppPaths.AppExeName)];
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var said = false;
        while (!held.All(Free))
        {
            if (clock.Elapsed >= limit) return false;
            if (!said) { Console.WriteLine("Waiting for Revifox to close..."); said = true; }
            Thread.Sleep(500);
        }
        return true;

        static bool Free(string path)
        {
            if (!File.Exists(path)) return true;
            try { using var _ = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); return true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
        }
    }

    private static string? AskHostToRetireJournal(string installDirectory)
    {
        const string unanswered = "The installed engine could not check the change history, so nothing was removed.";
        var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(installDirectory, AppPaths.EngineHostExeName), "--retire-settled-journal")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, WorkingDirectory = installDirectory };
        try
        {
            using var host = System.Diagnostics.Process.Start(start);
            if (host is null) return unanswered;
            var reason = host.StandardError.ReadToEndAsync();
            if (!host.WaitForExit(TimeSpan.FromMinutes(1))) { host.Kill(); return unanswered; }
            return host.ExitCode == 0 ? null : reason.Result.Trim() is { Length: > 0 } said ? said : unanswered;
        }
        catch (System.ComponentModel.Win32Exception) { return unanswered; }
    }

    private bool HasJournalArtifacts() => Directory.EnumerateFileSystemEntries(_engine, "journal.*").Any();

    private void RequireRetiredImagesUnmapped(string retired)
    {
        // Windows can rename the directory of a mapped image. Once retired under the private work directory,
        // require an exclusive write open before republishing the public path. No image bytes are changed.
        foreach (var executable in new[] { AppPaths.EngineHostExeName, AppPaths.AppExeName })
        {
            var image = Path.Combine(retired, executable);
            // A scanner, or an image still unloading, can hold the file for a moment: wait a little, then refuse as before.
            for (var attempt = 0; File.Exists(image); attempt++)
            {
                try { using var _ = _storage.AcquireWriter(image, readableByUsers: true); break; }
                catch (IOException) when (attempt < 20) { Thread.Sleep(250); }
            }
        }
    }

    // Both roles' replaced roots are revoked, so no later checkpoint, verifier or recovery brings them back.
    private static TrustFloorState ReplaceRoots(TrustFloorState floor, string releaseRootId, string catalogRootId)
    {
        string[] old = [floor.ActiveReleaseRootKeyId, floor.NativeCatalogRootKeyId ?? ""];
        if (floor.RevokedKeyIds.Contains(releaseRootId) || floor.RevokedKeyIds.Contains(catalogRootId)
            || releaseRootId != old[0] && old.Contains(releaseRootId) || catalogRootId != old[1] && old.Contains(catalogRootId))
            throw new InvalidDataException("Recovery needs roots that were never used or revoked on this PC.");
        return floor with
        {
            ActiveReleaseRootKeyId = releaseRootId,
            NativeCatalogRootKeyId = catalogRootId,
            RevokedKeyIds = [.. floor.RevokedKeyIds.Union(old.Where(id => id.Length > 0 && id != releaseRootId && id != catalogRootId)).Order(StringComparer.Ordinal)],
        };
    }

    /// <param name="recovering">The installed manifest was signed by the replaced root: its admin-only admission digest is what identifies it.</param>
    private bool PreservesDecoder(InstallAdmissionRecord previous, InnerPayloadManifestV1 next, byte[] releaseRoot, bool recovering)
    {
        if (previous.Architecture != next.Architecture) return false;
        var bytes = _storage.ReadBytes(Path.Combine(_install, NativeInstallPayload.ManifestName),
            TrustEnvelopeCodec.MaxEnvelopeBytes, readableByUsers: true);
        if (TrustEnvelopeCodec.DigestHex(bytes) != previous.InnerManifestSha256
            || !TrustEnvelopeCodec.TryOpenInnerManifest(bytes, _environment, _channel, out var envelope, out var input, out _)
            || envelope is null || !recovering && (envelope.KeyId != CatalogCodec.KeyId(releaseRoot)
                || !TrustEnvelopeCodec.VerifySignature(releaseRoot, input, envelope.Signature))
            || !TrustEnvelopeCodec.ValidateInnerManifest(envelope.Payload, out _))
            return false;

        var old = envelope.Payload;
        // A signed host that declares it reads at least the installed journal format replaces the decoder safely.
        if (old.JournalDecoderVersion is { } had && next.JournalDecoderVersion >= had)
        {
            VerifyTree(_install, bytes, NativeInstallPayload.Select(old, previous.FeatureName, previous.PackageByteLength), old.Architecture);
            return true;
        }
        if (previous.InterpreterVersion != next.InterpreterVersion) return false;
        const string helper = InnerPayloadManifestV1.MinimalHelperFeatureName;
        var oldHelper = NativeInstallPayload.Select(old, helper, previous.PackageByteLength);
        var newHelper = NativeInstallPayload.Select(next, helper, next.ClosureMembers.Sum(member => member.ByteLength));
        if (oldHelper.Count != newHelper.Count || oldHelper.Any(pair => !newHelper.TryGetValue(pair.Key, out var member) || member != pair.Value))
            return false;

        VerifyTree(_install, bytes, NativeInstallPayload.Select(old, previous.FeatureName, previous.PackageByteLength), old.Architecture);
        return true;
    }

    internal bool TreeMatches(string path, byte[] manifest, IReadOnlyDictionary<string, ClosureMemberV1> members, TrustArchitecture architecture)
    {
        if (!Directory.Exists(path)) return false;
        try { VerifyTree(path, manifest, members, architecture); return true; }
        catch (Exception ex) when (ex is IOException or InvalidDataException) { return false; }
    }

    internal void VerifyTree(string path, byte[] manifest, IReadOnlyDictionary<string, ClosureMemberV1> members, TrustArchitecture architecture)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in AuditExistingTree(path, relative => members.Keys.Any(member => member.StartsWith(relative + "/", StringComparison.Ordinal))))
        {
            var relative = Path.GetRelativePath(path, file).Replace('\\', '/');
            if (relative == NativeInstallPayload.ManifestName)
            {
                if (!_storage.ReadBytes(file, TrustEnvelopeCodec.MaxEnvelopeBytes, readableByUsers: true).AsSpan().SequenceEqual(manifest))
                    throw new InvalidDataException("Installed signed manifest differs from the verified envelope.");
            }
            else
            {
                if (!members.TryGetValue(relative, out var member)) throw new InvalidDataException("Unexpected installed file: " + relative);
                using var input = _storage.Read(file, member.ByteLength, readableByUsers: true);
                if (input.Length != member.ByteLength || Convert.ToHexStringLower(SHA256.HashData(input)) != member.Sha256)
                    throw new InvalidDataException("Installed member verification failed: " + relative);
                if (NativeHostImagePolicy.IsActivationMember(relative))
                {
                    input.Position = 0;
                    NativeHostImagePolicy.Verify(input, architecture, sqlite: relative == NativeHostImagePolicy.SqliteMember);
                }
            }
            seen.Add(relative);
        }
        if (seen.Count != members.Count + 1 || !seen.Contains(NativeInstallPayload.ManifestName))
            throw new InvalidDataException("Installed file closure is incomplete.");
    }

    internal static FileStream OpenHostActivationLock(string install, string data)
    {
        if (!string.Equals(install, AppPaths.DefaultInstallRoot, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(data, AppPaths.DefaultEngineDataDirectory, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Native host activation requires the fixed machine paths.");
        RequireProtectedNtfsLocation(install);
        if (InstallDestinationPolicy.CheckProtectedMachineData(data) is { } problem) throw new UnauthorizedAccessException(problem);
        RequireAdminOnlyExisting(data);
        return new NativeInstallStorage(true).Read(Path.Combine(data, LockFileName), 0);
    }

    internal static void VerifyHostTree(string install, byte[] manifest, InstallAdmissionRecord admission, InnerPayloadManifestV1 inner)
    {
        var members = NativeInstallPayload.Select(inner, admission.FeatureName, admission.PackageByteLength);
        if (!members.ContainsKey(AppPaths.EngineHostExeName)) throw new InvalidDataException("This payload publishes an inactive helper.");
        new ProtectedNativeInstall(install, install + ".LabSetup", AppPaths.DefaultProgramDataRoot, protect: true,
            new Profile(admission.Environment, admission.Channel)).VerifyTree(install, manifest, members, admission.Architecture);
    }

    private IReadOnlyList<string> AuditExistingTree(string root, Func<string, bool>? expectedDirectory = null)
    {
        var files = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.TryPop(out var dir))
        {
            NativeInstallStorage.RequireLinkFreePath(dir);
            if (_protect && (!DirectoryAclGuard.IsOwnedByAdministrators(dir)
                || !DirectoryAclGuard.VerifyDirectorySecurity(dir, AclProfile.InstallDirectory).IsCompliant))
                throw new UnauthorizedAccessException("Native installed directory ACL is unsafe.");
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException("Native installed tree contains a link.");
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (expectedDirectory is not null && !expectedDirectory(Path.GetRelativePath(root, path).Replace('\\', '/')))
                        throw new InvalidDataException("Unexpected directory in native installation.");
                    pending.Push(path);
                }
                else
                {
                    using var file = _storage.Read(path, TrustEnvelopeCodec.MaxArtifactBytes, readableByUsers: true);
                    files.Add(path);
                }
            }
        }
        return files;
    }

    private void RemoveTree(string path)
    {
        if (!Directory.Exists(path)) return;
        if (!AppPaths.IsPathUnderRoot(path, _work)) throw new InvalidOperationException("Cleanup target is outside protected installation work storage.");
        _ = AuditExistingTree(path);
        Directory.Delete(path, recursive: true);
    }

    private void WriteDevelopmentTrust(byte[] releaseRoot, byte[] catalogRoot)
    {
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("environment", "Development");
            json.WriteString("channel", _channel);
            json.WriteString("releaseRootPublicKeyHex", Convert.ToHexStringLower(releaseRoot));
            json.WriteString("rootPublicKeyHex", Convert.ToHexStringLower(catalogRoot));
            json.WriteEndObject();
        }
        _storage.AtomicWrite(Path.Combine(_engine, TrustConfigFileName), buffer.ToArray());
    }

    private static void ValidateRoot(ECDsa key, byte[] bytes)
    {
        key.ImportSubjectPublicKeyInfo(bytes, out var used);
        if (used != bytes.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new CryptographicException("The build must pin canonical P-256 release and catalog public keys.");
    }

    /// <param name="machineData">True for a place under the protected machine-data root (the installed updater copy and its staged input): still admin-only, link-free and local NTFS, but not refused for being under ProgramData.</param>
    private static void RequireProtectedNtfsLocation(string path, bool machineData = false)
    {
        if ((machineData ? InstallDestinationPolicy.CheckProtectedMachineData(path) : InstallDestinationPolicy.Check(path)) is { } problem) throw new UnauthorizedAccessException(problem);
        RequireNtfs(path);
    }

    private static void RequireNtfs(string path)
    {
        if (new DriveInfo(Path.GetPathRoot(path)!).DriveFormat != "NTFS")
            throw new UnauthorizedAccessException("The protected native installer requires NTFS.");
    }

    private static void RequireAdminOnlyExisting(string path)
    {
        if (!DirectoryAclGuard.IsOwnedByAdministrators(path)
            || !DirectoryAclGuard.VerifyDirectorySecurity(path, AclProfile.AdminOnlyEngine).IsCompliant)
            throw new UnauthorizedAccessException("Bootstrap inputs must already be in a protected administrator directory.");
    }
}
