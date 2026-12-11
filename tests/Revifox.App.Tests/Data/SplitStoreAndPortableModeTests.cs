using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Quarantine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Quarantine;
using Revifox.Storage;

namespace Revifox.App.Tests.Data;

/// <summary>
/// installed-mode split store (read-only shared ProgramData measurements.db + per-user writable user-state.db)
/// and portable diagnosis-only enforcement tests.
/// </summary>
// Runs alone: InstalledEngineLauncher.UiLanguage is process-wide and every shell another test opens writes it.
[CollectionDefinition("ProcessEnvironment", DisableParallelization = true)]
public sealed class ProcessEnvironmentCollection;

[Collection("ProcessEnvironment")]
public sealed class SplitStoreAndPortableModeTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-app-split-" + Guid.NewGuid().ToString("N"));

    public SplitStoreAndPortableModeTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempRoot))
        {
            foreach (var f in Directory.EnumerateFiles(_tempRoot, "*", SearchOption.AllDirectories))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); } catch (IOException) { }
            }
            try { Directory.Delete(_tempRoot, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void Split_store_keeps_shared_measurements_db_read_only_while_keep_as_is_and_user_scans_work()
    {
        var sharedPath = Path.Combine(_tempRoot, "shared", "measurements.db");
        var userPath = Path.Combine(_tempRoot, "user", "user-state.db");
        var t0 = new DateTimeOffset(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);

        // Seed shared DB as the watcher would (checkpointed to DELETE mode with zero WAL sidecars).
        using (var writer = MeasurementStore.Open(sharedPath, readOnly: false, checkpointToDeleteOnClose: true))
        {
            writer.UpsertBoots([new BootRecord(t0, BootType.Cold, 32_000, 15_000, 17_000, 11)]);
            writer.RecordRun(new RunRecord(t0.AddMinutes(3), SourceStatus.Ok, 1, 1));
            writer.MarkRunCompleted(t0.AddMinutes(3));
        }

        // Mark shared DB read-only on disk to prove LiveAppData NEVER attempts to write to it.
        File.SetAttributes(sharedPath, FileAttributes.ReadOnly);
        var sharedHashBefore = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(sharedPath)));

        var data = new LiveAppData(sharedPath, userStateDatabasePath: userPath);

        // 1. Watcher status and timeline read cleanly from read-only shared DB.
        var facts = data.LoadSettingsFacts();
        Assert.True(facts.DatabaseFound);
        Assert.Equal(LastRunHealth.Ok, facts.LastRun);

        var timeline = data.LoadTimeline();
        Assert.False(timeline.DatabaseError);

        // 2. Seed a user scan into user-state.db (simulating standard-user Scan writing to %LOCALAPPDATA%).
        using (var userWriter = MeasurementStore.Open(userPath))
        {
            var scanAt = t0.AddHours(1);
            userWriter.RecordMetrics(
            [
                new MetricSample(MetricNames.BootSeconds, 32.0, "s", scanAt, MetricKind.Aggregate, 1, 0, scanAt),
                new MetricSample(MetricNames.FreePercent, 8.0, "percent", scanAt, MetricKind.Single, 1, 0, scanAt),
                new MetricSample(MetricNames.StorageClass, (int)HealthScoreStorageClass.Nvme, "class", scanAt, MetricKind.Single, 1, 0, scanAt),
                new MetricSample(MetricNames.RamClass, (int)HealthScoreRamClass.Gb16, "class", scanAt, MetricKind.Single, 1, 0, scanAt),
            ]);
        }

        var home = data.LoadHome();
        Assert.False(home.DatabaseError);
        Assert.Equal(LastRunHealth.Ok, home.LastRun);
        Assert.NotNull(home.LastScanUtc);

        // 3. "Keep as is" writes strictly to user-state.db and toggles cleanly.
        var beforeFindings = data.LoadFindings();
        Assert.False(beforeFindings.NoScanYet);
        var lowSpace = Assert.Single(beforeFindings.Findings, f => f.Id.Contains("storage", StringComparison.OrdinalIgnoreCase));

        Assert.True(data.SetKeptAsIs(lowSpace.Id, true));
        var afterKeep = data.LoadFindings();
        Assert.Contains(afterKeep.KeptAsIs, f => f.Id == lowSpace.Id);
        Assert.DoesNotContain(afterKeep.Findings, f => f.Id == lowSpace.Id);

        Assert.True(data.SetKeptAsIs(lowSpace.Id, false));
        var afterUnkeep = data.LoadFindings();
        Assert.Contains(afterUnkeep.Findings, f => f.Id == lowSpace.Id);

        // 4. Shared DB remained byte-for-byte identical with zero -wal/-shm sidecars created.
        var sharedHashAfter = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(sharedPath)));
        Assert.Equal(sharedHashBefore, sharedHashAfter);
        Assert.False(File.Exists(sharedPath + "-wal"));
        Assert.False(File.Exists(sharedPath + "-shm"));
    }

    [Fact]
    public async Task Portable_mode_enforces_diagnosis_only_and_refuses_engine_launch()
    {
        using var portableClient = new PortableDiagnosisOnlyEngineClient();
        Assert.Equal(EngineConnection.Unavailable, portableClient.Connection);

        var ex1 = await Assert.ThrowsAsync<EngineUnavailableException>(() => portableClient.GetStatusAsync(CancellationToken.None));
        Assert.Contains("diagnosis-only", ex1.Message, StringComparison.OrdinalIgnoreCase);

        var ex2 = await Assert.ThrowsAsync<EngineUnavailableException>(() => portableClient.PlanAsync("b1", ["e1"], ["e1"], CancellationToken.None));
        Assert.Contains("diagnosis-only", ex2.Message, StringComparison.OrdinalIgnoreCase);

        var ex3 = await Assert.ThrowsAsync<EngineUnavailableException>(() => portableClient.PlanSafeFixesAsync("b2", [], CancellationToken.None));
        Assert.Contains("diagnosis-only", ex3.Message, StringComparison.OrdinalIgnoreCase);

        // Portable app folder cannot build an installed engine launch.
        var portableApp = Path.Combine(_tempRoot, "portable", AppPaths.AppExeName);
        Directory.CreateDirectory(Path.GetDirectoryName(portableApp)!);
        File.WriteAllText(portableApp, "stub");
        File.WriteAllText(Path.Combine(Path.GetDirectoryName(portableApp)!, AppPaths.EngineHostExeName), "stub");

        // No recorded install here (so the result does not depend on whether this PC has Revifox installed): the engine host beside the portable copy is never used.
        var noInstall = Path.Combine(_tempRoot, "no-such-install");
        Assert.False(InstalledEngineLauncher.TryBuildLaunchStartInfo(portableApp, "pipe-1", out var psi, out var reason, [@"C:\Program Files\Revifox"], recordedInstallDir: () => noInstall));
        Assert.Null(psi);
        Assert.Contains("diagnosis-only", reason, StringComparison.OrdinalIgnoreCase);

        // Trusted install root with engine host present succeeds with dry-run-only --ipc-session args and Verb=runas.
        var trustedRoot = Path.Combine(_tempRoot, "TrustedProgramFiles", "Revifox");
        Directory.CreateDirectory(trustedRoot);
        var installedApp = Path.Combine(trustedRoot, AppPaths.AppExeName);
        var installedHost = Path.Combine(trustedRoot, AppPaths.EngineHostExeName);
        File.WriteAllText(installedApp, "stub");
        File.WriteAllText(installedHost, "stub");

        // A folder a standard user could change never gets an elevation prompt, even when it is the recorded install folder.
        Assert.False(InstalledEngineLauncher.TryBuildLaunchStartInfo(installedApp, "Revifox.Engine.Test", out var unsafePsi, out var unsafeReason, [trustedRoot], _ => "Standard users can change this folder."));
        Assert.Null(unsafePsi);
        Assert.Equal("Standard users can change this folder.", unsafeReason);

        Assert.True(InstalledEngineLauncher.TryBuildLaunchStartInfo(installedApp, "Revifox.Engine.Test", out var okPsi, out _, [trustedRoot], _ => null));
        Assert.NotNull(okPsi);
        Assert.Equal(installedHost, okPsi!.FileName);
        Assert.Equal("runas", okPsi.Verb);
        Assert.True(okPsi.UseShellExecute);
        Assert.Contains("--ipc-session", okPsi.Arguments, StringComparison.Ordinal);
        Assert.DoesNotContain("--apply", okPsi.Arguments, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Installed_fix_preview_triggers_uac_launcher_and_completes_dry_run_while_passive_status_does_not_launch()
    {
        var trustedRoot = Path.Combine(_tempRoot, "TrustedPF", "Revifox");
        Directory.CreateDirectory(trustedRoot);
        var installedApp = Path.Combine(trustedRoot, AppPaths.AppExeName);
        var installedHost = Path.Combine(trustedRoot, AppPaths.EngineHostExeName);
        File.WriteAllText(installedApp, "stub");
        File.WriteAllText(installedHost, "stub");

        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-uac-preview-" + Guid.NewGuid().ToString("N");
        ProcessStartInfo? launchedPsi = null;
        Task<ServerEnd>? serverTask = null;

        bool LaunchFakeEngineServer(ProcessStartInfo psi)
        {
            launchedPsi = psi;
            var server = new NamedPipeIpcServer(
                new PipeServerOptions
                {
                    PipeName = pipeName,
                    LaunchingUserSid = me,
                    LaunchingSessionId = sessionId,
                    AllowedImageRoots = [trustedRoot],
                    ServerIdleTimeout = TimeSpan.FromSeconds(10),
                    ExitWhenSessionEnds = true,
                },
                new DryRunPreviewStubHandler(),
                new FixedCallerIdentity(new CallerIdentity(9001, me, sessionId, installedApp)),
                new AlwaysSignedStub());
            serverTask = server.RunAsync(CancellationToken.None);
            return true;
        }

        using var client = new IpcEngineClient(
            connectPassive: ct => EnginePipe.ConnectAsync(pipeName, TimeSpan.FromMilliseconds(150), new SameUserSameSessionCheck(), ct),
            connectForPreview: ct => EnginePipe.ConnectOrLaunchAsync(
                installedApp,
                pipeName,
                TimeSpan.FromMilliseconds(150),
                TimeSpan.FromSeconds(5),
                new SameUserSameSessionCheck(),
                ct,
                startProcess: LaunchFakeEngineServer,
                trustedInstallRoots: [trustedRoot],
                verifyInstallDirectory: _ => null));

        // 1. Passive GetStatus must NOT trigger a UAC launch.
        await Assert.ThrowsAsync<EngineUnavailableException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));
        Assert.Null(launchedPsi);

        // 2. Explicit fix-preview action (ReviewViewModel.PlanSafeFixesAsync) launches the engine via InstalledEngineLauncher
        // and completes an authenticated dry-run connection.
        var services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client, runtimeMode: RuntimeMode.Installed);
        var review = new ReviewViewModel(services);
        review.Refresh();
        await review.PlanSafeFixesAsync();

        Assert.NotNull(launchedPsi);
        Assert.Equal(installedHost, launchedPsi!.FileName);
        Assert.Equal("runas", launchedPsi.Verb);
        Assert.True(launchedPsi.UseShellExecute);
        Assert.Contains($"--pipe {pipeName}", launchedPsi.Arguments, StringComparison.Ordinal);
        Assert.Equal(EngineConnection.Connected, client.Connection);
        Assert.NotEmpty(review.PlanMode);

        // Dispose client so server finishes SessionEnded cleanly.
        client.Dispose();
        Assert.NotNull(serverTask);
        var end = await serverTask!.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.Equal(ServerEnd.SessionEnded, end);
    }

    // ---- a portable copy may use only the recorded, verified install's engine host ----

    private string HelperInstall(bool withHost = true)
    {
        var dir = Path.Combine(_tempRoot, "helper-" + Guid.NewGuid().ToString("N")[..8], "Revifox");
        Directory.CreateDirectory(dir);
        if (withHost) File.WriteAllText(Path.Combine(dir, AppPaths.EngineHostExeName), "stub");
        return dir;
    }

    private string PortableApp()
    {
        var app = Path.Combine(_tempRoot, "usb-" + Guid.NewGuid().ToString("N")[..8], AppPaths.AppExeName);
        Directory.CreateDirectory(Path.GetDirectoryName(app)!);
        File.WriteAllText(app, "stub");
        File.WriteAllText(Path.Combine(Path.GetDirectoryName(app)!, AppPaths.EngineHostExeName), "planted host beside the portable copy");
        return app;
    }

    [Fact]
    public void A_portable_copy_launches_the_recorded_verified_install_host_with_the_usual_arguments_and_never_the_one_beside_it()
    {
        var install = HelperInstall();
        var app = PortableApp();
        InstalledEngineLauncher.UiLanguage = "en";
        Assert.True(InstalledEngineLauncher.TryBuildLaunchStartInfo(app, "Revifox.Engine.Test", out var psi, out var reason, null, _ => null, () => install), reason);
        Assert.Equal(Path.Combine(install, AppPaths.EngineHostExeName), psi!.FileName);
        Assert.Equal("runas", psi.Verb);
        Assert.Equal(install, psi.WorkingDirectory);
        Assert.Contains("--ipc-session --pipe Revifox.Engine.Test --user-sid ", psi.Arguments, StringComparison.Ordinal);
        Assert.EndsWith(" --ui-language en", psi.Arguments, StringComparison.Ordinal);
        try
        {
            InstalledEngineLauncher.UiLanguage = "fa";
            Assert.True(InstalledEngineLauncher.TryBuildLaunchStartInfo(app, "Revifox.Engine.Test", out var faPsi, out _, null, _ => null, () => install));
            Assert.EndsWith(" --ui-language fa", faPsi!.Arguments, StringComparison.Ordinal);
            InstalledEngineLauncher.UiLanguage = "evil value";
            Assert.True(InstalledEngineLauncher.TryBuildLaunchStartInfo(app, "Revifox.Engine.Test", out var badPsi, out _, null, _ => null, () => install));
            Assert.EndsWith(" --ui-language en", badPsi!.Arguments, StringComparison.Ordinal);
        }
        finally { InstalledEngineLauncher.UiLanguage = "en"; }
        Assert.DoesNotContain(Path.GetDirectoryName(app)!, psi.FileName, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_portable_copy_with_no_install_or_an_install_without_a_host_gets_todays_diagnosis_only_refusal()
    {
        var app = PortableApp();
        foreach (var recorded in new[] { Path.Combine(_tempRoot, "absent"), HelperInstall(withHost: false) })
        {
            Assert.False(InstalledEngineLauncher.TryResolveEngineHost(app, out var host, out var dir, out var reason, null, _ => null, () => recorded));
            Assert.Equal((string.Empty, string.Empty), (host, dir));
            Assert.Equal(PortableDiagnosisOnlyEngineClient.RefusalMessage, reason);
        }
    }

    [Fact]
    public void A_recorded_install_a_standard_user_could_change_or_that_sits_behind_a_reparse_point_is_refused()
    {
        var app = PortableApp();
        var install = HelperInstall();
        Assert.False(InstalledEngineLauncher.TryResolveEngineHost(app, out _, out _, out var reason, null, _ => "Standard users can change this folder.", () => install));
        Assert.Equal("Standard users can change this folder.", reason);

        var real = HelperInstall();
        var link = Path.Combine(_tempRoot, "junction-" + Guid.NewGuid().ToString("N")[..8]);
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{real}\"") { CreateNoWindow = true, UseShellExecute = false })!) mk.WaitForExit();
        try
        {
            Assert.True(Directory.Exists(link));
            Assert.False(InstalledEngineLauncher.TryResolveEngineHost(app, out _, out _, out _, null, _ => null, () => link));
        }
        finally { if (Directory.Exists(link)) Directory.Delete(link); }
    }

    [Fact]
    public void A_recorded_value_with_unsafe_syntax_falls_back_to_the_default_install_and_a_copy_inside_the_install_is_the_installed_app()
    {
        var app = PortableApp();
        // Traversal and device syntax in the recorded value are not used; the default Program Files folder is, and it has no host in this test.
        foreach (var recorded in new[] { @"C:\Program Files\Revifox\..\Evil", @"\\server\share\Revifox", @"\\?\C:\Revifox" })
            Assert.Equal(AppPaths.DefaultInstallRoot, AppPaths.ResolveInstallRoot(recorded));

        var install = HelperInstall();
        var inside = Path.Combine(install, AppPaths.AppExeName);
        File.WriteAllText(inside, "stub");
        Assert.True(InstalledEngineLauncher.TryResolveEngineHost(inside, out var host, out _, out _, [install], _ => null, () => Path.Combine(_tempRoot, "ignored")));
        Assert.Equal(Path.Combine(install, AppPaths.EngineHostExeName), host);
        Assert.NotNull(app);
    }

    [Fact]
    public void The_shell_uses_the_installed_host_for_a_portable_copy_only_when_one_is_verified_and_never_for_a_scan_only_build_or_example_data()
    {
        var options = new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "home");
        var withHelper = new ShellHost(options, Path.Combine(_tempRoot, "h1.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: false, portableHelperAvailable: true);
        Assert.IsType<IpcEngineClient>(withHelper.RealEngineClient);
        Assert.True(withHelper.QuarantineService.IsDiagnosisOnlyBlocked); // quarantine stays blocked in a portable copy

        var without = new ShellHost(options, Path.Combine(_tempRoot, "h2.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: false, portableHelperAvailable: false);
        Assert.IsType<PortableDiagnosisOnlyEngineClient>(without.RealEngineClient);

        var scanOnlyBuild = new ShellHost(options, Path.Combine(_tempRoot, "h3.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: true, portableHelperAvailable: true);
        Assert.IsType<PrivateDiagnosisOnlyEngineClient>(scanOnlyBuild.RealEngineClient);
    }

    [Fact]
    public void A_portable_copy_of_a_different_version_than_the_installed_host_is_refused_before_any_permission_prompt_and_says_why()
    {
        var install = HelperInstall();
        var app = PortableApp();
        var host = Path.Combine(install, AppPaths.EngineHostExeName);
        string? Version(string path) => path == host ? "1.1.0" : "1.0.9";

        Assert.False(InstalledEngineLauncher.TryResolveEngineHost(app, out var h, out var dir, out var reason, null, _ => null, () => install, Version));
        Assert.Equal(InstalledEngineLauncher.VersionMismatchMessage, reason);
        Assert.Equal((string.Empty, string.Empty), (h, dir));

        Assert.True(InstalledEngineLauncher.TryResolveEngineHost(app, out _, out _, out _, null, _ => null, () => install, _ => "1.1.0"));
    }

    [Fact]
    public async Task A_portable_copy_with_a_helper_never_starts_or_contacts_the_engine_on_its_own_and_words_itself_from_what_it_can_reach()
    {
        var options = new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "home");
        var helper = new ShellHost(options, Path.Combine(_tempRoot, "n1.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: false, portableHelperAvailable: true);
        var client = Assert.IsType<IpcEngineClient>(helper.RealEngineClient);
        var passive = await Record.ExceptionAsync(() => client.GetStatusAsync(CancellationToken.None));
        Assert.True(passive is not null || client.Connection != EngineConnection.Connected);   // no session was launched: nothing to talk to until an explicit click
        Assert.NotEqual(EngineConnection.Connected, client.Connection);
        Assert.Equal("ReviewPortableHelperNote", helper.CreateRuntimeServices().PortableNoteKey);

        var scanOnly = new ShellHost(options, Path.Combine(_tempRoot, "n2.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: false, portableHelperAvailable: false);
        Assert.Equal("ReviewPortableNote", scanOnly.CreateRuntimeServices().PortableNoteKey);

        var mismatch = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy, (_, _) => Task.CompletedTask), new PortableDiagnosisOnlyEngineClient(versionMismatch: true));
        Assert.Equal("ReviewPortableMismatchNote", mismatch.PortableNoteKey);

        var strict = new ShellHost(options, Path.Combine(_tempRoot, "n3.db"), runtimeMode: RuntimeMode.Portable, diagnosisOnly: true, portableHelperAvailable: true);
        Assert.Null(strict.CreateRuntimeServices().PortableNoteKey);
    }

    [Fact]
    public void Portable_mode_blocks_live_quarantine_moves_restores_and_deletes_while_installed_mode_allows_them()
    {
        var sampleFile = Path.Combine(_tempRoot, "user-doc.tmp");
        File.WriteAllText(sampleFile, "important-user-data");
        var qDir = Path.Combine(_tempRoot, "QuarantineStore");

        var prevEnv = Environment.GetEnvironmentVariable("REVIFOX_QUARANTINE_DIR");
        Environment.SetEnvironmentVariable("REVIFOX_QUARANTINE_DIR", qDir);
        try
        {
            // 1. Portable mode via ShellHost wires PortableDiagnosisOnlyQuarantineService and blocks all live mutations.
            var portableHost = new ShellHost(
                new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "changes"),
                Path.Combine(_tempRoot, "portable.db"),
                runtimeMode: RuntimeMode.Portable);
            Assert.IsType<PortableDiagnosisOnlyQuarantineService>(portableHost.QuarantineService);
            Assert.True(portableHost.QuarantineService.IsDiagnosisOnlyBlocked);

            var portableServices = portableHost.CreateRuntimeServices();
            var portableChanges = new ChangesViewModel(portableServices, () => sampleFile, _ => true);
            portableChanges.LoadQuarantine();
            Assert.False(portableChanges.ChooseQuarantineFileCommand.CanExecute(null));
            Assert.False(portableChanges.PurgeExpiredCommand.CanExecute(null));

            var moveRefused = portableHost.QuarantineService.QuarantineFile(sampleFile);
            Assert.Equal(QuarantineOutcome.Failed, moveRefused.Outcome);
            Assert.Contains("diagnosis-only", moveRefused.Reason, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(sampleFile));
            Assert.False(Directory.Exists(qDir));

            var restoreRefused = portableHost.QuarantineService.RestoreItem("any-id");
            Assert.Equal(RestoreOutcome.Failed, restoreRefused.Outcome);
            Assert.Contains("diagnosis-only", restoreRefused.Reason, StringComparison.OrdinalIgnoreCase);

            var deleteRefused = portableHost.QuarantineService.DeletePermanently("any-id", confirmedIrreversible: true);
            Assert.Equal(0, deleteRefused.PurgedCount);
            Assert.Contains(deleteRefused.Notes, n => n.Contains("diagnosis-only", StringComparison.OrdinalIgnoreCase));

            var purgeRefused = portableHost.QuarantineService.PurgeExpired();
            Assert.Equal(0, purgeRefused.PurgedCount);

            // 2. Installed mode via ShellHost wires LocalUserQuarantineService and allows move -> restore -> permanent delete.
            var installedHost = new ShellHost(
                new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "changes"),
                Path.Combine(_tempRoot, "installed.db"),
                runtimeMode: RuntimeMode.Installed);
            Assert.IsType<StoreBackedUserQuarantineService>(installedHost.QuarantineService);
            Assert.False(installedHost.QuarantineService.IsDiagnosisOnlyBlocked);

            var moved = installedHost.QuarantineService.QuarantineFile(sampleFile);
            Assert.Equal(QuarantineOutcome.Quarantined, moved.Outcome);
            Assert.NotNull(moved.Entry);
            Assert.False(File.Exists(sampleFile));

            var restored = installedHost.QuarantineService.RestoreItem(moved.Entry!.Id, overwriteExisting: false);
            Assert.Equal(RestoreOutcome.Restored, restored.Outcome);
            Assert.True(File.Exists(sampleFile));

            var movedAgain = installedHost.QuarantineService.QuarantineFile(sampleFile);
            Assert.Equal(QuarantineOutcome.Quarantined, movedAgain.Outcome);
            var purged = installedHost.QuarantineService.DeletePermanently(movedAgain.Entry!.Id, confirmedIrreversible: true);
            Assert.Equal(1, purged.PurgedCount);
            Assert.False(File.Exists(sampleFile));
        }
        finally
        {
            Environment.SetEnvironmentVariable("REVIFOX_QUARANTINE_DIR", prevEnv);
        }
    }

    [Fact]
    public async Task Portable_mode_disables_preview_safe_fixes_hides_try_again_and_explains_scanning_and_diagnosis()
    {
        var prevCulture = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        try
        {
            var portableHost = new ShellHost(
                new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "review"),
                Path.Combine(_tempRoot, "portable-ux.db"),
                runtimeMode: RuntimeMode.Portable);
            var services = portableHost.CreateRuntimeServices();

            var review = new ReviewViewModel(services);
            review.Refresh();
            Assert.True(review.PortableDiagnosisOnly);
            Assert.False(review.PlanSafeFixesCommand.CanExecute(null));
            Assert.False(review.PlanCommand.CanExecute(null));
            Assert.Contains("scanning and diagnosis", review.ModeNote, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(Revifox.App.Resources.Strings.Get("Engine_PortableDiagnosisOnly"), review.EngineLabel);

            var changes = new ChangesViewModel(services);
            await changes.LoadAsync();
            Assert.True(changes.PortableDiagnosisOnly);
            Assert.False(changes.ShowEngineUnavailable);
            Assert.Equal(Revifox.App.Resources.Strings.Get("Engine_PortableDiagnosisOnly"), changes.EngineLabel);

            WpfHost.Invoke(() =>
            {
                Revifox.App.Design.DesignTheme.Install(Revifox.App.Design.ThemeVariant.Light);
                ScreenResources.Install();
                var window = new System.Windows.Window { Content = new ChangesView { DataContext = changes } };
                var root = Revifox.App.Tests.Shell.ShellFx.Layout(window, 960, 700);
                var visibleButtons = Revifox.App.Tests.Shell.ShellFx.Descendants(root)
                    .OfType<System.Windows.Controls.Primitives.ButtonBase>()
                    .Where(Revifox.App.Tests.Shell.ShellFx.Visible)
                    .Select(b => b.Content?.ToString() ?? "")
                    .ToList();
                Assert.DoesNotContain(Revifox.App.Resources.Strings.Get("ButtonRetry"), visibleButtons);
                var texts = Revifox.App.Tests.Shell.ShellFx.Texts(root);
                Assert.Contains(texts, t => t.Contains(Revifox.App.Resources.Strings.Get("ChangesPortableTitle")));
            });
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.CurrentCulture = prevCulture;
        }
    }

    private sealed class FixedCallerIdentity(CallerIdentity id) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connected) => id;
    }

    private sealed class AlwaysSignedStub : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) => true;
    }

    private sealed class DryRunPreviewStubHandler : IRequestHandler
    {
        public StatusReply GetStatus(GetStatusBody body) => new()
        {
            ProtocolVersion = IpcLimits.ProtocolVersion,
            DryRun = true,
            Changes = [],
            Truncated = false,
        };

        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => new()
        {
            BatchId = body.BatchId,
            DryRun = true,
            ModeReason = "Dry-run preview",
            Entries = [],
            PreflightIssues = [],
            Halted = false,
        };

        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) => new()
        {
            BatchId = body.BatchId,
            DryRun = true,
            ModeReason = "Dry-run preview",
            ManagedPcBanner = false,
            HealthyPcRuleApplied = true,
            Summary = "Healthy PC",
            Recommended = [],
            Plan = null,
        };

        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) => throw new NotImplementedException();
        public CancelReply Cancel(CancelBody body) => new() { Outcome = CancelOutcome.NothingToCancel };
    }
}
