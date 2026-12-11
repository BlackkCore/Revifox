using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Diagnostics;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine.Host;
using Revifox.Updater;

namespace Revifox.Security.Tests;

public sealed class ProtectedNativeInstallTests : IDisposable
{
    [Fact]
    public void Managed_host_image_cannot_enter_the_native_activation_closure()
    {
        using var image = File.OpenRead(typeof(Revifox.Engine.Host.EngineHostRunner).Assembly.Location);
        Assert.Throws<InvalidDataException>(() => NativeHostImagePolicy.Verify(image, TrustArchitecture.X64, sqlite: false));
    }

    private const string Full = InnerPayloadManifestV1.FullFeatureName;
    private const string Helper = InnerPayloadManifestV1.MinimalHelperFeatureName;
    private const string InactiveHost = "Revifox.Engine.Host.dll";
    private static readonly string Verifier = new('a', 64);
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("revifox-native-");
    private readonly ECDsa _release = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _catalog = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;
    private string Install => Path.Combine(_root.FullName, "installed");
    private string Engine => Path.Combine(_root.FullName, "data", AppPaths.EngineSubfolder);
    private ProtectedNativeInstall Installer(bool protect = false) => new(Install, Path.Combine(_root.FullName, "work"), Path.GetDirectoryName(Engine)!, protect);

    [Fact]
    public void Missing_pending_destination_is_not_an_unsafe_existing_tree()
    {
        Assert.False(Installer(protect: true).TreeMatches(Install, [], new Dictionary<string, ClosureMemberV1>(), TrustArchitecture.X64));
    }

    [Theory]
    [InlineData(Full)]
    [InlineData(Helper)]
    public void Installs_exact_profile_repairs_and_uninstalls_without_resetting_floors(string feature)
    {
        var bundle = Bundle();
        Assert.Equal(InstallAdmissionStage.Pending, Run(Installer(), bundle, NativeInstallAction.Verify, feature).Stage);
        Assert.False(Directory.Exists(Engine));

        var result = Run(Installer(), bundle, feature: feature);
        Assert.Equal(InstallAdmissionStage.Committed, result.Stage);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), bundle, NativeInstallAction.Check, feature).Stage);
        Assert.Equal(ReleaseArtifactKind.NativeInstallPayload, result.ArtifactKind);
        Assert.True(LoadAdmission(out var admission), admission);
        Assert.Equal(feature == Full, File.Exists(Path.Combine(Install, AppPaths.AppExeName)));
        Assert.False(File.Exists(Path.Combine(Install, AppPaths.EngineHostExeName)));
        Assert.Equal("host-one", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.Equal("private configuration", File.ReadAllText(Path.Combine(Install, "runtime", "config.json")));

        File.WriteAllText(Path.Combine(Install, InactiveHost), "corrupt");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, NativeInstallAction.Check, feature));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), bundle, NativeInstallAction.Repair, feature).Stage);
        Assert.Equal("host-one", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        // Same length, different bytes: the size check cannot be what refuses it.
        File.WriteAllText(Path.Combine(Install, InactiveHost), "host-onX");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, NativeInstallAction.Check, feature));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), bundle, NativeInstallAction.Repair, feature).Stage);
        File.WriteAllText(Path.Combine(Engine, "journal.db"), "preserve this journal fixture");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, NativeInstallAction.Uninstall, feature));
        Assert.True(LoadAdmission(out _));
        File.Delete(Path.Combine(Engine, "journal.db"));
        Assert.Equal(InstallAdmissionStage.Removed, Run(Installer(), bundle, NativeInstallAction.Uninstall, feature).Stage);
        Assert.False(LoadAdmission(out _));
        Assert.False(Directory.Exists(Install));
        Assert.True(File.Exists(Path.Combine(Engine, TrustFloorState.FileName)));
    }

    [Theory]
    [InlineData("pending")]
    [InlineData("retired")]
    [InlineData("published")]
    public void Interrupted_replacement_resumes_only_with_the_same_signed_profile(string boundary)
    {
        var first = Bundle();
        Run(Installer(), first);
        var next = Bundle(monotonic: 2, sequence: 2, host: "host-two");
        var installer = Installer();
        installer.AtBoundary = phase =>
        {
            if (phase != boundary) return;
            Assert.False(LoadAdmission(out _));
            Assert.Throws<IOException>(() => File.OpenWrite(Path.Combine(next.Path, ProtectedNativeInstall.PayloadFileName)));
            throw new IOException("Fixture interruption.");
        };
        Assert.Throws<IOException>(() => Run(installer, next));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), first));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), next, feature: Helper));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), next).Stage);
        Assert.Equal("host-two", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.True(LoadAdmission(out _));
    }

    [Fact]
    public void Interrupted_removal_remains_inactive_and_can_finish()
    {
        var bundle = Bundle();
        Run(Installer(), bundle);
        var installer = Installer();
        installer.AtBoundary = phase => { if (phase == "removed-files") throw new IOException("Fixture interruption."); };
        Assert.Throws<IOException>(() => Run(installer, bundle, NativeInstallAction.Uninstall));
        Assert.False(LoadAdmission(out _));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle));
        Assert.Equal(InstallAdmissionStage.Removed, Run(Installer(), bundle, NativeInstallAction.Uninstall).Stage);
        Assert.False(Directory.Exists(Install));
    }

    [Fact]
    public void Rejects_wrong_pins_verifier_signing_identity_and_payload_bytes()
    {
        var bundle = Bundle();
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle with { CheckpointSha256 = new('0', 64) }));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, verifier: new('b', 64)));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, releaseRoot: _catalog.ExportSubjectPublicKeyInfo(), catalogRoot: _release.ExportSubjectPublicKeyInfo()));
        File.AppendAllText(Path.Combine(bundle.Path, ProtectedNativeInstall.PayloadFileName), "tamper");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle));
        Assert.False(Directory.Exists(Install));
        Assert.False(LoadAdmission(out _));
    }

    [Fact]
    public void Refuses_linked_native_input_and_legacy_install_path_without_using_them()
    {
        var bundle = Bundle();
        var payload = Path.Combine(bundle.Path, ProtectedNativeInstall.PayloadFileName);
        Assert.True(CreateHardLink(Path.Combine(bundle.Path, "alias.bin"), payload, 0), $"CreateHardLink Win32 {Marshal.GetLastWin32Error()}");
        Assert.Throws<UnauthorizedAccessException>(() => Run(Installer(), bundle));
        Assert.False(Directory.Exists(Install));
        File.Delete(Path.Combine(bundle.Path, "alias.bin"));
        Directory.CreateDirectory(Install);
        File.WriteAllText(Path.Combine(Install, "existing.txt"), "preserve this legacy directory");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle));
        Assert.Equal("preserve this legacy directory", File.ReadAllText(Path.Combine(Install, "existing.txt")));
    }

    [Fact]
    public void Refuses_catalog_root_change_after_initial_publication()
    {
        var bundle = Bundle();
        Run(Installer(), bundle);
        using var unapproved = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle, NativeInstallAction.Check, catalogRoot: unapproved.ExportSubjectPublicKeyInfo()));
        Assert.True(LoadAdmission(out _));
    }

    [Theory]
    [InlineData("../ignored.exe")]
    [InlineData("runtime/COM1.txt")]
    [InlineData("runtime/config.json/child.dll")]
    [InlineData("Runtime/alias.dll")]
    [InlineData("preinstall.ps1")]
    [InlineData(AppPaths.EngineHostExeName)]
    [InlineData(AppPaths.EngineHostExeName + ".manifest")]
    [InlineData(AppPaths.EngineHostExeName + ".local/alias.dll")]
    public void Rejects_signed_invalid_extraction_names(string name)
    {
        var bundle = Bundle(extra: name);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), bundle));
        Assert.False(Directory.Exists(Install));
    }

    [Fact]
    public void A_higher_checkpoint_revocation_survives_rejection_and_old_checkpoint_replay()
    {
        var first = Bundle();
        Run(Installer(), first);
        var revoked = Bundle(sequence: 2, revoked: ["1.1.0"]);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), revoked));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), first));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out var reason), reason);
        Assert.Contains("1.1.0", floor!.RevokedReleaseVersions);
    }

    [Fact]
    public void A_newer_checkpoint_cannot_lower_the_previously_authenticated_release_minimum()
    {
        Run(Installer(), Bundle());
        Assert.Throws<InvalidDataException>(() => Run(Installer(), Bundle(sequence: 2, minRelease: "1.1.1")));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), Bundle(sequence: 3), NativeInstallAction.Repair));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out var reason), reason);
        Assert.Equal("1.1.1", floor!.CheckpointMinReleaseVersion);
        Assert.Equal("1.1.0", floor.HighestReleaseVersion);
    }

    [Fact]
    public void A_rolled_back_checkpoint_epoch_cannot_advance_protected_sequence_or_revocations()
    {
        Run(Installer(), Bundle(epoch: 2));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), Bundle(sequence: 2, revoked: ["1.1.0"])));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out var reason), reason);
        Assert.Equal(1, floor!.HighestCheckpointSequence);
        Assert.Empty(floor.RevokedReleaseVersions);
    }

    [Fact]
    public void Native_forward_catalog_must_meet_checkpoint_version_epoch_and_revocations()
    {
        var bundle = Bundle();
        var admission = Run(Installer(), bundle);
        Assert.True(TrustEnvelopeCodec.TryOpenInnerManifest(File.ReadAllBytes(Path.Combine(bundle.Path, NativeInstallPayload.ManifestName)),
            TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out var manifest, out _, out _));
        var signer = admission.RequiredCatalogKeyId;
        var floor = new TrustFloorState { HighestCatalogVersion = 2, HighestCatalogEpoch = 1, NativeCatalogRootKeyId = "catalog-root" };
        var closure = new AdmittedReleaseClosure(admission, manifest!.Payload, floor, 1);

        Assert.True(closure.AllowsForwardCatalog(2, signer));
        Assert.False(closure.AllowsForwardCatalog(1, signer));
        Assert.False((closure with { FloorState = floor with { HighestCatalogEpoch = 2 } }).AllowsForwardCatalog(2, signer));
        Assert.False((closure with { FloorState = floor with { RevokedKeyIds = [signer] } }).AllowsForwardCatalog(2, signer));
        Assert.False((closure with { FloorState = floor with { RevokedKeyIds = ["catalog-root"] } }).AllowsForwardCatalog(2, signer));
    }

    [Fact]
    public void Rejected_decoder_change_keeps_old_release_floor_and_desktop_update_preserves_the_journal()
    {
        var first = Bundle();
        Run(Installer(), first);
        var journal = Path.Combine(Engine, "journal.db");
        File.WriteAllText(journal, "authenticated journal fixture bytes");
        var changedDecoder = Bundle(monotonic: 2, sequence: 2, host: "host-two");
        Assert.Throws<InvalidDataException>(() => Run(Installer(), changedDecoder, verifier: new('b', 64)));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), changedDecoder));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out var reason), reason);
        Assert.Equal(1, floor!.HighestReleaseMonotonic);
        Assert.Equal(2, floor.HighestCheckpointSequence);
        Assert.True(LoadAdmission(out _));

        var desktopOnly = Bundle(monotonic: 2, sequence: 2, desktop: "desktop-two", interpreter: "1.1.0");
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), desktopOnly).Stage);
        Assert.Equal("desktop-two", File.ReadAllText(Path.Combine(Install, AppPaths.AppExeName)));
        Assert.Equal("host-one", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.Equal("authenticated journal fixture bytes", File.ReadAllText(journal));
    }

    [Theory]
    [InlineData(3, 3, true)]
    [InlineData(3, 4, true)]
    [InlineData(3, 2, false)]
    [InlineData(3, null, false)]
    [InlineData(null, 3, false)]
    public void A_changed_host_replaces_the_decoder_only_when_both_signed_manifests_say_it_still_reads_the_journal(int? installed, int? incoming, bool allowed)
    {
        Run(Installer(), Bundle(journalDecoder: installed));
        var journal = Path.Combine(Engine, "journal.db");
        File.WriteAllText(journal, "journal fixture bytes");
        var next = Bundle(monotonic: 2, sequence: 2, host: "host-two", journalDecoder: incoming);

        if (allowed) Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), next).Stage);
        else Assert.Throws<InvalidDataException>(() => Run(Installer(), next));
        Assert.Equal(allowed ? "host-two" : "host-one", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.Equal("journal fixture bytes", File.ReadAllText(journal));
    }

    [Fact]
    public void A_first_install_over_a_journal_left_by_an_earlier_installation_keeps_it_for_the_declared_decoder()
    {
        Directory.CreateDirectory(Engine);
        var journal = Path.Combine(Engine, "journal.db");
        File.WriteAllText(journal, "legacy journal bytes");

        Assert.Throws<InvalidDataException>(() => Run(Installer(), Bundle()));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), Bundle(journalDecoder: 3)).Stage);
        Assert.Equal("legacy journal bytes", File.ReadAllText(journal));
    }

    [Fact]
    public void Complete_removal_asks_the_installed_host_to_archive_a_settled_journal_and_otherwise_keeps_everything()
    {
        var bundle = Bundle();
        Run(Installer(), bundle);
        var data = new Revifox.Engine.Windows.AdminDataDirectory(Engine, enforceAdminAcl: false);
        var key = new byte[32];
        using (Revifox.Engine.ChangeJournal.Open(data, null, key)) { }
        var journal = Path.Combine(Engine, "journal.db");

        var refusing = Remover(_ => "2 changes are still in effect");
        Assert.Equal("2 changes are still in effect", Assert.Throws<InvalidDataException>(() => Run(refusing, bundle, NativeInstallAction.Uninstall)).Message);
        Assert.True(LoadAdmission(out _));
        Assert.True(File.Exists(journal));

        string? asked = null;
        var retiring = Remover(folder =>
        {
            asked = folder;
            // What the real host does first: it holds the install lock shared for as long as it runs.
            using var activation = new FileStream(Path.Combine(Engine, ProtectedNativeInstall.LockFileName), FileMode.Open, FileAccess.Read, FileShare.Read);
            return Revifox.Engine.Windows.JournalRetirement.Retire(data, () => Revifox.Engine.ChangeJournal.Open(data, null, key), _now);
        });
        Assert.Equal(InstallAdmissionStage.Removed, Run(retiring, bundle, NativeInstallAction.Uninstall).Stage);

        Assert.Equal(Install, asked);
        Assert.False(Directory.Exists(Install));
        Assert.False(File.Exists(journal));
        Assert.Single(Directory.GetFiles(Path.Combine(Engine, Revifox.Engine.Windows.JournalRetirement.ArchiveFolder), "journal.db", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData(Full)]
    [InlineData(Helper)]
    public void Removal_from_Settings_needs_no_bundle_and_keeps_the_floors(string feature)
    {
        Run(Installer(), Bundle(), feature: feature);
        var root = _release.ExportSubjectPublicKeyInfo();
        File.WriteAllText(Path.Combine(Engine, "journal.db"), "preserve this journal fixture");
        Assert.Throws<InvalidDataException>(() => Installer().Remove(root));
        Assert.True(LoadAdmission(out _));
        File.Delete(Path.Combine(Engine, "journal.db"));

        Assert.Equal(InstallAdmissionStage.Removed, Installer().Remove(root).Stage);
        Assert.False(Directory.Exists(Install));
        Assert.True(File.Exists(Path.Combine(Engine, TrustFloorState.FileName)));
        // Asking again is harmless: the setup program then finishes clearing its own shortcuts.
        Assert.Equal(InstallAdmissionStage.Removed, Installer().Remove(root).Stage);
    }

    [Fact]
    public void Removal_from_Settings_refuses_changed_files_and_another_root_and_can_resume()
    {
        Run(Installer(), Bundle());
        var root = _release.ExportSubjectPublicKeyInfo();
        Assert.Throws<InvalidDataException>(() => Installer().Remove(_catalog.ExportSubjectPublicKeyInfo()));
        File.WriteAllText(Path.Combine(Install, "unexpected.txt"), "not ours");
        Assert.Throws<InvalidDataException>(() => Installer().Remove(root));
        File.Delete(Path.Combine(Install, "unexpected.txt"));

        var installer = Installer();
        installer.AtBoundary = phase => { if (phase == "removed-files") throw new IOException("Fixture interruption."); };
        Assert.Throws<IOException>(() => installer.Remove(root));
        Assert.Equal(InstallAdmissionStage.Removed, Installer().Remove(root).Stage);
        Assert.False(Directory.Exists(Install));
    }

    private ProtectedNativeInstall Remover(Func<string, string?> retire) =>
        new(Install, Path.Combine(_root.FullName, "work"), Path.GetDirectoryName(Engine)!, false) { RetireSettledJournal = retire };

    [Fact]
    public void An_update_waits_while_Revifox_holds_the_install_lock_and_goes_on_once_it_is_closed()
    {
        Run(Installer(), Bundle());
        var data = Path.GetDirectoryName(Engine)!;
        using (new FileStream(Path.Combine(Engine, ProtectedNativeInstall.LockFileName), FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.False(ProtectedNativeInstall.WaitUntilClosed(Install, data, TimeSpan.Zero));
        Assert.True(ProtectedNativeInstall.WaitUntilClosed(Install, data, TimeSpan.Zero));
    }

    [Fact]
    public void Shared_activation_handle_blocks_repair_and_removal()
    {
        var bundle = Bundle();
        Run(Installer(), bundle);
        using var shared = new FileStream(Path.Combine(Engine, ProtectedNativeInstall.LockFileName), FileMode.Open, FileAccess.Read, FileShare.Read);
        Assert.Throws<IOException>(() => Run(Installer(), bundle, NativeInstallAction.Repair));
        Assert.Throws<IOException>(() => Run(Installer(), bundle, NativeInstallAction.Uninstall));
        Assert.True(LoadAdmission(out _));
    }

    [Theory]
    [InlineData(AppPaths.EngineHostExeName)]
    [InlineData(AppPaths.AppExeName)]
    public void Publication_waits_for_a_retired_image_mapped_before_the_host_lock(string executable)
    {
        Run(Installer(), Bundle());
        var image = Path.Combine(Install, executable);
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), image, overwrite: true);
        var next = Bundle(monotonic: 2, sequence: 2, host: "host-two");
        var start = new ProcessStartInfo(image, "/d /q /k")
        {
            WorkingDirectory = _root.FullName, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true,
        };
        using (var process = Process.Start(start)!)
        {
            try
            {
                Assert.Throws<IOException>(() => Run(Installer(), next));
                Assert.False(Directory.Exists(Install));
                Assert.True(File.Exists(Path.Combine(_root.FullName, "work", "retired", executable)));
                Assert.False(LoadAdmission(out _));
            }
            finally
            {
                process.StandardInput.WriteLine("exit");
                if (!process.WaitForExit(3000)) { process.Kill(); process.WaitForExit(); }
            }
        }
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), next).Stage);
    }

    [Fact]
    public async Task Publication_goes_on_when_a_retired_file_is_held_only_for_a_moment()
    {
        Run(Installer(), Bundle());
        var installer = Installer();
        Task? holder = null;
        installer.AtBoundary = phase =>
        {
            if (phase != "retired") return;
            var held = new FileStream(Path.Combine(_root.FullName, "work", "retired", AppPaths.AppExeName), FileMode.Open, FileAccess.Read, FileShare.Read);
            holder = Task.Run(async () => { await Task.Delay(600); held.Dispose(); });
        };
        Assert.Equal(InstallAdmissionStage.Committed, Run(installer, Bundle(monotonic: 2, sequence: 2, host: "host-two")).Stage);
        await holder!;
    }

    [Fact]
    public void Development_publication_cannot_open_production_or_unqualified_host_activation()
    {
        Run(Installer(), Bundle());
        Assert.True(LoadAdmission(out _));
        Assert.False(ProtectedClosureValidator.VerifyAdmittedReleaseClosure(Install, Engine, EngineHostTrustConfig.CompiledProduction(),
            environmentVariables: new Dictionary<string, string?>()).Admitted);
        var lab = new EngineHostTrustConfig
        {
            Environment = TrustEnvironment.Development, Channel = TrustChannels.DevelopmentFixture,
            RootPublicKeyHex = Convert.ToHexString(_catalog.ExportSubjectPublicKeyInfo()),
            ReleaseRootPublicKeyHex = Convert.ToHexString(_release.ExportSubjectPublicKeyInfo()),
        };
        var result = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(Install, Engine, lab, environmentVariables: new Dictionary<string, string?>());
        Assert.False(result.Admitted);
        Assert.Contains("native publications run only in the native host", result.Reason);
    }

    [Fact]
    public void Update_never_creates_an_installation_and_continues_the_existing_profile()
    {
        var first = Bundle();
        ProtectedNativeInstall Updater() => new(Install, Path.Combine(_root.FullName, "work"), Path.GetDirectoryName(Engine)!, false) { UpdateOnly = true };
        Assert.Throws<InvalidDataException>(() => Run(Updater(), first));   // nothing installed yet
        Assert.False(Directory.Exists(Install));

        Run(Installer(), first, feature: Helper);
        var next = Bundle(monotonic: 2, sequence: 2, host: "host-two");
        // The caller names Full, but an update keeps the installed helper profile: it cannot widen what the owner installed.
        var updated = Run(Updater(), next, feature: Full);
        Assert.Equal(Helper, updated.FeatureName);
        Assert.Equal("host-two", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.False(File.Exists(Path.Combine(Install, AppPaths.AppExeName)));
        Assert.Throws<InvalidDataException>(() => Run(Updater(), first, feature: Full));   // rollback stays refused by the floors
        Assert.Throws<InvalidDataException>(() => Run(Updater(), next, NativeInstallAction.Uninstall));   // an update is never a removal
    }

    [Fact]
    public void Update_input_is_copied_whole_from_exactly_four_files_and_an_interrupted_copy_is_not_replaced_before_commit()
    {
        var source = Bundle().Path;
        var engine = Directory.CreateDirectory(Path.Combine(_root.FullName, "engine-copy")).FullName;
        var storage = new NativeInstallStorage(false);

        Assert.Throws<InvalidDataException>(() => ProtectedNativeInstall.StageUpdateInput(ProtectedNativeInstall.ResumeToken, engine, storage));   // nothing interrupted yet
        var staged = ProtectedNativeInstall.StageUpdateInput(source, engine, storage);
        // A process killed outright never settles the copy: it is still the staging folder, and that is what --resume must find (the signature check refuses a torn copy).
        Assert.Equal(staged, ProtectedNativeInstall.StageUpdateInput(ProtectedNativeInstall.ResumeToken, engine, storage));
        Assert.Equal(Directory.EnumerateFiles(source).Select(Path.GetFileName).Order(), Directory.EnumerateFiles(staged).Select(Path.GetFileName).Order());
        foreach (var file in Directory.EnumerateFiles(source))
            Assert.Equal(File.ReadAllBytes(file), File.ReadAllBytes(Path.Combine(staged, Path.GetFileName(file))));

        File.WriteAllText(Path.Combine(source, "extra.txt"), "x");
        Assert.Throws<InvalidDataException>(() => ProtectedNativeInstall.StageUpdateInput(source, engine, storage));
        File.Delete(Path.Combine(source, "extra.txt"));
        File.Delete(Path.Combine(source, ProtectedNativeInstall.CheckpointFileName));
        Assert.Throws<InvalidDataException>(() => ProtectedNativeInstall.StageUpdateInput(source, engine, storage));

        var incoming = Path.Combine(engine, ProtectedNativeInstall.UpdaterFolder, ProtectedNativeInstall.IncomingFolder);
        Directory.CreateDirectory(incoming);
        File.WriteAllText(Path.Combine(incoming, "marker"), "interrupted copy");
        Assert.Equal(incoming, ProtectedNativeInstall.StageUpdateInput(ProtectedNativeInstall.ResumeToken, engine, storage));
        Assert.Equal("interrupted copy", File.ReadAllText(Path.Combine(incoming, "marker")));   // the settled copy wins over a newer staging folder

        // With no Pending transaction, a leftover (a refused or abandoned download) is dropped when a new copy is staged, so it can never be resumed instead of the new one.
        File.WriteAllText(Path.Combine(source, ProtectedNativeInstall.CheckpointFileName), "checkpoint");
        _ = ProtectedNativeInstall.StageUpdateInput(source, engine, storage);
        Assert.False(Directory.Exists(incoming));

        // While a transaction is Pending, the copy of a killed process is kept (settled) before the next download is staged: it is what the transaction resumes from.
        File.WriteAllText(Path.Combine(engine, InstallAdmissionRecord.FileName), """{"stage":"Pending"}""");
        File.WriteAllText(Path.Combine(staged, "marker"), "killed pending copy");
        _ = ProtectedNativeInstall.StageUpdateInput(source, engine, storage);
        Assert.Equal("killed pending copy", File.ReadAllText(Path.Combine(incoming, "marker")));
    }

    /// <summary>a lost or compromised root is replaced by hand on an installed PC without lowering a floor or losing the journal.</summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Manual_recovery_replaces_the_roots_keeps_floors_and_journal_and_never_lets_the_old_root_back(bool newRelease, bool newCatalog)
    {
        var first = Bundle(journalDecoder: 3, revoked: ["1.0.9"]);
        Run(Installer(), first);
        var journal = Path.Combine(Engine, "journal.db");
        File.WriteAllText(journal, "unresolved recovery bytes");

        using var release = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var catalog = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var releaseKey = newRelease ? release : _release;
        var catalogKey = newCatalog ? catalog : _catalog;
        var releaseSpki = releaseKey.ExportSubjectPublicKeyInfo();
        var catalogSpki = catalogKey.ExportSubjectPublicKeyInfo();
        SignedBundle Next(long sequence, int monotonic = 2, int? decoder = 3) => Bundle(monotonic: monotonic, sequence: sequence, host: "host-two",
            journalDecoder: decoder, releaseKey: releaseKey, catalogKey: catalogKey);

        // An ordinary install or repair never changes roots, and recovery does not skip the floors or the journal rule.
        Assert.Throws<InvalidDataException>(() => Run(Installer(), Next(2), releaseRoot: releaseSpki, catalogRoot: catalogSpki));
        foreach (var refused in new[] { Next(1), Next(2, monotonic: 1), Next(2, decoder: null) })
            Assert.Throws<InvalidDataException>(() => Run(Installer(), refused, NativeInstallAction.Recover, releaseRoot: releaseSpki, catalogRoot: catalogSpki));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var before, out var why), why);
        Assert.Equal(CatalogCodec.KeyId(_release.ExportSubjectPublicKeyInfo()), before!.ActiveReleaseRootKeyId);
        Assert.Empty(before.RevokedKeyIds);

        var next = Next(2);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), next, NativeInstallAction.Recover, releaseRoot: releaseSpki, catalogRoot: catalogSpki).Stage);
        Assert.Equal("host-two", File.ReadAllText(Path.Combine(Install, InactiveHost)));
        Assert.Equal("unresolved recovery bytes", File.ReadAllText(journal));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out why), why);
        Assert.Equal(CatalogCodec.KeyId(releaseSpki), floor!.ActiveReleaseRootKeyId);
        Assert.Equal(CatalogCodec.KeyId(catalogSpki), floor.NativeCatalogRootKeyId);
        Assert.Equal(2, floor.HighestCheckpointSequence);
        Assert.Equal(2, floor.HighestReleaseMonotonic);
        Assert.Contains("1.0.9", floor.RevokedReleaseVersions);
        Assert.Equal((newRelease ? 1 : 0) + (newCatalog ? 1 : 0), floor.RevokedKeyIds.Count);

        // The replaced root cannot return: not through its own verifier, and not through another recovery.
        var old = Bundle(monotonic: 3, sequence: 3, host: "host-three", journalDecoder: 3);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), old));
        Assert.Throws<InvalidDataException>(() => Run(Installer(), old, NativeInstallAction.Recover));
        Assert.Equal("host-two", File.ReadAllText(Path.Combine(Install, InactiveHost)));
    }

    [Theory]
    [InlineData("pending")]
    [InlineData("retired")]
    [InlineData("published")]
    public void Interrupted_recovery_resumes_and_recovery_can_replace_an_unfinished_installation(string boundary)
    {
        Run(Installer(), Bundle());
        var unfinished = Installer();
        unfinished.AtBoundary = phase => { if (phase == "pending") throw new IOException("Fixture interruption."); };
        Assert.Throws<IOException>(() => Run(unfinished, Bundle(monotonic: 2, sequence: 2, host: "host-two")));

        using var release = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = release.ExportSubjectPublicKeyInfo();
        var next = Bundle(monotonic: 3, sequence: 3, host: "host-three", releaseKey: release);
        var installer = Installer();
        installer.AtBoundary = phase => { if (phase == boundary) throw new IOException("Fixture interruption."); };
        Assert.Throws<IOException>(() => Run(installer, next, NativeInstallAction.Recover, releaseRoot: spki));
        Assert.False(LoadAdmission(out _));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), next, NativeInstallAction.Recover, releaseRoot: spki).Stage);
        Assert.Equal("host-three", File.ReadAllText(Path.Combine(Install, InactiveHost)));
    }

    [Fact]
    public void Installing_and_removing_drop_the_shared_history_summary_an_earlier_release_wrote()
    {
        var export = Path.Combine(Path.GetDirectoryName(Engine)!, AppPaths.ExportSubfolder, AppPaths.AppliedChangesFileName);
        Directory.CreateDirectory(Path.GetDirectoryName(export)!);
        File.WriteAllText(export, "every account's changes");
        var bundle = Bundle();
        Run(Installer(), bundle);
        Assert.False(File.Exists(export));
        File.WriteAllText(export, "machine changes");
        Run(Installer(), bundle, NativeInstallAction.Uninstall);
        Assert.False(File.Exists(export));
    }

    /// <summary>The same release files under a new checkpoint made by the production tool: renewal, revocation, another approved verifier.</summary>
    private SignedBundle Renew(SignedBundle bundle, string expectError = "", params string[] options)
    {
        var folder = _root.CreateSubdirectory(Guid.NewGuid().ToString("N")).FullName;
        var key = Path.Combine(folder, "release.pem");
        File.WriteAllText(key, _release.ExportPkcs8PrivateKeyPem());
        foreach (var name in new[] { ProtectedNativeInstall.ReleaseFileName, NativeInstallPayload.ManifestName, ProtectedNativeInstall.PayloadFileName })
            File.Copy(Path.Combine(bundle.Path, name), Path.Combine(folder, name));
        var checkpoint = Path.Combine(folder, ProtectedNativeInstall.CheckpointFileName);
        var error = new StringWriter();
        // The tool stamps the wall clock; one second past _now would read as "issued in the future".
        if (!options.Contains("--issued")) options = [.. options, "--issued", _now.ToUnixTimeSeconds().ToString()];
        var exit = Cli.Run(["checkpoint", "--release-key", key, "--previous", Path.Combine(bundle.Path, ProtectedNativeInstall.CheckpointFileName),
            "--out", checkpoint, .. options], new StringWriter(), error);
        File.Delete(key);
        if (expectError.Length > 0) { Assert.Contains(expectError, error.ToString()); Assert.False(File.Exists(checkpoint)); return bundle; }
        Assert.True(exit == 0, error.ToString());
        return new(folder, TrustEnvelopeCodec.DigestHex(File.ReadAllBytes(checkpoint)));
    }

    private string VerifierImage(string content, out string sha256)
    {
        var path = Path.Combine(_root.FullName, "verifier-" + content);
        File.WriteAllText(path, content);
        sha256 = TrustEnvelopeCodec.DigestHex(File.ReadAllBytes(path));
        return path;
    }

    [Fact]
    public void A_renewed_checkpoint_serves_the_same_release_after_the_old_one_expired_and_cannot_be_rolled_back()
    {
        var first = Bundle();   // valid for one day
        Run(Installer(), first);
        var later = _now.AddDays(10);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), first, NativeInstallAction.Repair, now: later));
        var renewed = Renew(first, options: ["--issued", later.ToUnixTimeSeconds().ToString()]);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), renewed, NativeInstallAction.Repair, now: later).Stage);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), renewed, NativeInstallAction.Repair, now: later.AddDays(30)));   // 30 days, no more
        Assert.Throws<InvalidDataException>(() => Run(Installer(), first, NativeInstallAction.Repair));   // the older sequence is gone for good
        Assert.Equal(InstallAdmissionStage.Removed, Run(Installer(), renewed, NativeInstallAction.Uninstall, now: later).Stage);
    }

    [Fact]
    public void Two_verifier_builds_stay_approved_across_renewals_until_one_is_revoked()
    {
        var first = Bundle();
        Run(Installer(), first);
        var image = VerifierImage("next", out var hash);
        var length = new FileInfo(image).Length;
        var both = Renew(first, options: ["--add-verifier", image]);
        var renewed = Renew(both);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), renewed, NativeInstallAction.Repair).Stage);   // the protected copy already on the PC
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), renewed, NativeInstallAction.Repair, verifier: hash, verifierLength: length).Stage);

        var revoked = Renew(renewed, options: ["--revoke-verifier", Verifier]);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), revoked, NativeInstallAction.Repair));
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), revoked, NativeInstallAction.Repair, verifier: hash, verifierLength: length).Stage);
        // Carried forward by every later checkpoint, and not undone by trying.
        var after = Renew(revoked);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), after, NativeInstallAction.Repair));
        Assert.True(ReleaseTrustVerifier.TryLoadFloor(Engine, out var floor, out var reason), reason);
        Assert.Contains(Verifier, floor!.RevokedVerifierSha256s);
    }

    [Fact]
    public void The_checkpoint_tool_never_lowers_a_floor_or_lives_longer_than_thirty_days_or_continues_a_foreign_chain()
    {
        var first = Bundle(sequence: 5, minRelease: "1.1.0");
        Renew(first, expectError: "sequence must go up", "--sequence", "5");
        Renew(first, expectError: "lower than before", "--min-version", "1.0.0");
        Renew(first, expectError: "1 to 30 days", "--valid-days", "31");
        Renew(first, expectError: "cannot be read for this profile", "--profile", "Production");
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Renew(Bundle(releaseKey: other), expectError: "not signed by the expected release key");
    }

    /// <summary>One release's own files under the checkpoint another bundle came with: what the guide asks for on a PC that is behind.</summary>
    private SignedBundle UnderCheckpointOf(SignedBundle release, SignedBundle checkpoint)
    {
        var folder = _root.CreateSubdirectory(Guid.NewGuid().ToString("N")).FullName;
        foreach (var file in Directory.EnumerateFiles(release.Path)) File.Copy(file, Path.Combine(folder, Path.GetFileName(file)));
        File.Copy(Path.Combine(checkpoint.Path, ProtectedNativeInstall.CheckpointFileName), Path.Combine(folder, ProtectedNativeInstall.CheckpointFileName), overwrite: true);
        return new(folder, checkpoint.CheckpointSha256);
    }

    /// <summary>the install guide's rules for repairing and removing a release that is no longer the latest.</summary>
    [Fact]
    public void An_older_installation_is_repaired_and_removed_with_its_own_release_files_and_the_latest_checkpoint()
    {
        var installed = Bundle();
        Run(Installer(), installed);
        var latest = Bundle(monotonic: 2, sequence: 2, host: "host-two");
        const string exact = "Repair or removal requires the exact admitted payload and profile.";

        Assert.Equal(exact, Assert.Throws<InvalidDataException>(() => Run(Installer(), latest, NativeInstallAction.Repair)).Message);
        Assert.Equal(exact, Assert.Throws<InvalidDataException>(() => Run(Installer(), latest, NativeInstallAction.Uninstall)).Message);
        Assert.Throws<InvalidDataException>(() => Run(Installer(), installed, NativeInstallAction.Repair)); // its own older checkpoint is behind the floor now

        var own = UnderCheckpointOf(installed, latest);
        Assert.Equal(exact, Assert.Throws<InvalidDataException>(() => Run(Installer(), own, NativeInstallAction.Repair, feature: Helper)).Message);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), own, NativeInstallAction.Repair).Stage);
        Assert.Equal(InstallAdmissionStage.Removed, Run(Installer(), own, NativeInstallAction.Uninstall).Stage);
    }

    [Fact]
    public void A_revoked_installation_is_removed_by_installing_the_latest_release_first()
    {
        var installed = Bundle();
        Run(Installer(), installed);
        var latest = Bundle(monotonic: 2, sequence: 2, host: "host-two", revoked: ["1.1.0"]);

        Assert.Equal("Release version is revoked.", Assert.Throws<InvalidDataException>(
            () => Run(Installer(), UnderCheckpointOf(installed, latest), NativeInstallAction.Uninstall)).Message);
        Assert.Equal(InstallAdmissionStage.Committed, Run(Installer(), latest).Stage);
        Assert.Equal(InstallAdmissionStage.Removed, Run(Installer(), latest, NativeInstallAction.Uninstall).Stage);
    }

    private bool LoadAdmission(out string reason) => ProtectedInstallHandoff.TryLoadCommittedAdmission(Engine, Install,
        TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out _, out reason);

    private sealed record SignedBundle(string Path, string CheckpointSha256);

    private InstallAdmissionRecord Run(ProtectedNativeInstall installer, SignedBundle bundle, NativeInstallAction action = NativeInstallAction.Install,
        string feature = Full, string? verifier = null, byte[]? releaseRoot = null, byte[]? catalogRoot = null, DateTimeOffset? now = null, long verifierLength = 128) => installer.Run(action, feature,
            bundle.Path, bundle.CheckpointSha256, releaseRoot ?? _release.ExportSubjectPublicKeyInfo(), catalogRoot ?? _catalog.ExportSubjectPublicKeyInfo(),
            TrustArchitecture.X64, verifier ?? Verifier, verifierLength, 26200, now ?? _now);

    private SignedBundle Bundle(int monotonic = 1, long sequence = 1, string host = "host-one", string? extra = null, string[]? revoked = null,
        string desktop = "desktop", string? interpreter = null, string minRelease = "1.1.0", long epoch = 1, int? journalDecoder = null,
        ECDsa? releaseKey = null, ECDsa? catalogKey = null)
    {
        releaseKey ??= _release;
        catalogKey ??= _catalog;
        var folder = _root.CreateSubdirectory(Guid.NewGuid().ToString("N")).FullName;
        var map = new SortedDictionary<string, byte[]>(StringComparer.Ordinal)
        {
            [AppPaths.AppExeName] = System.Text.Encoding.UTF8.GetBytes(desktop),
            [InactiveHost] = System.Text.Encoding.UTF8.GetBytes(host),
            ["runtime/config.json"] = "private configuration"u8.ToArray(),
        };
        if (extra is not null) map.Add(extra, "invalid"u8.ToArray());
        var members = map.Select(p => new ClosureMemberV1
        {
            RelativeMember = p.Key, ByteLength = p.Value.Length, Sha256 = TrustEnvelopeCodec.DigestHex(p.Value),
            Role = p.Key.EndsWith(".exe", StringComparison.Ordinal) ? ClosureMemberRole.ProgramBinary
                : p.Key.EndsWith(".dll", StringComparison.Ordinal) ? ClosureMemberRole.ManagedAssembly : ClosureMemberRole.Resource,
        }).ToArray();
        var version = monotonic == 1 ? "1.1.0" : $"1.1.{monotonic - 1}";
        var manifest = new InnerPayloadManifestV1
        {
            SchemaVersion = 1, Product = "revifox", Version = version, MonotonicVersion = monotonic, Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode, SourceRevision = "b30a6e7", InterpreterVersion = interpreter ?? version, JournalDecoderVersion = journalDecoder,
            RequiredCatalogKeyId = CatalogCodec.KeyId(catalogKey.ExportSubjectPublicKeyInfo()), MinCatalogVersion = 1, MinPolicyEpoch = 1,
            ClosureMembers = members, FeatureSets = [new() { FeatureName = Full, MemberNames = map.Keys.ToArray() },
                new() { FeatureName = Helper, MemberNames = [InactiveHost, "runtime/config.json"] }],
        };
        const TrustEnvironment dev = TrustEnvironment.Development;
        const string channel = TrustChannels.DevelopmentFixture;
        var inner = TrustSigner.SignInnerManifest(releaseKey, dev, channel, epoch, manifest);
        var payload = map.Values.SelectMany(bytes => bytes).ToArray();
        var outer = TrustSigner.SignOuterRecord(releaseKey, dev, channel, epoch, new OuterReleaseRecordV1
        {
            SchemaVersion = 1, Product = "revifox", ArtifactKind = ReleaseArtifactKind.NativeInstallPayload, Version = version,
            MonotonicVersion = monotonic, Architecture = TrustArchitecture.X64, UpgradeCode = manifest.UpgradeCode, SourceRevision = manifest.SourceRevision,
            ArtifactName = ProtectedNativeInstall.PayloadFileName, ArtifactByteLength = payload.Length, ArtifactSha256 = TrustEnvelopeCodec.DigestHex(payload),
            InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(inner), MinCheckpointSequence = 1, MinOsBuild = 22000, SupportedFeatures = [Full, Helper],
        });
        var checkpoint = TrustSigner.SignCheckpoint(releaseKey, dev, channel, epoch, new TrustCheckpointV1
        {
            SchemaVersion = 1, Sequence = sequence, IssuedAtUnix = _now.AddMinutes(-1).ToUnixTimeSeconds(), ExpiresAtUnix = _now.AddDays(1).ToUnixTimeSeconds(),
            MinReleaseVersion = minRelease, MinReleaseEpoch = epoch, MinCatalogEpoch = 1, MinCatalogVersion = 1,
            ApprovedVerifiers = [new() { Architecture = TrustArchitecture.X64, ByteLength = 128, Version = "1.1.0", Sha256 = Verifier }],
            RevokedInterpreterVersions = [], RevokedKeyIds = [], RevokedReleaseVersions = revoked ?? [], RevokedVerifierSha256s = [],
        });
        File.WriteAllBytes(Path.Combine(folder, ProtectedNativeInstall.CheckpointFileName), checkpoint);
        File.WriteAllBytes(Path.Combine(folder, ProtectedNativeInstall.ReleaseFileName), outer);
        File.WriteAllBytes(Path.Combine(folder, NativeInstallPayload.ManifestName), inner);
        File.WriteAllBytes(Path.Combine(folder, ProtectedNativeInstall.PayloadFileName), payload);
        return new(folder, TrustEnvelopeCodec.DigestHex(checkpoint));
    }

    public void Dispose()
    {
        _release.Dispose();
        _catalog.Dispose();
        _root.Delete(recursive: true);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string link, string target, nint security);
}
