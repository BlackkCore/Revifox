using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Server;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Engine.Host;

/// <summary>Environment seams for <see cref="EngineHostRunner"/> so automated tests can exercise every boundary cleanly.</summary>
[SupportedOSPlatform("windows")]
public sealed record EngineHostEnvironment
{
    public required string? ProcessPath { get; init; }
    public IReadOnlyList<string>? TrustedInstallRoots { get; init; }
    /// <summary>Returns why the install folder must not be trusted, or null.</summary>
    public Func<string, string?>? VerifyInstallDirectory { get; init; }
    /// <summary>Runs <c>schtasks.exe</c> with the given arguments and returns its exit code.</summary>
    public Func<IReadOnlyList<string>, int>? RunSchtasks { get; init; }
    public required string EngineDataDirectory { get; init; }
    public required string CatalogDirectory { get; init; }
    public required string UpdatesDirectory { get; init; }
    public string? ExportDirectory { get; init; }
    public string EngineVersion { get; init; } = typeof(EngineHostEnvironment).Assembly.GetName().Version!.ToString(3);
    public Func<DateTimeOffset>? Clock { get; init; }
    public bool EnforceAdminAcl { get; init; } = true;
    public bool VerifySelfSignature { get; init; } = true;
    public Func<EngineHostTrustConfig, ISignatureVerifier>? CreateSignatureVerifier { get; init; }
    public IMsiPackageInspector? MsiInspector { get; init; }
    public IInstallerRunner? InstallerRunner { get; init; }
    public Func<ISystemAdapter>? CreateSystemAdapter { get; init; }
    public Func<ITargetEnumerator>? CreateTargetEnumerator { get; init; }
    public Func<IDependencyProbe>? CreateDependencyProbe { get; init; }
    public ICallerIdentityProvider? CallerIdentityProvider { get; init; }

    public static EngineHostEnvironment Live() => new()
    {
        ProcessPath = Environment.ProcessPath,
        TrustedInstallRoots = null,
        EngineDataDirectory = AppPaths.DefaultEngineDataDirectory,
        CatalogDirectory = AppPaths.DefaultCatalogCacheDirectory,
        UpdatesDirectory = AppPaths.DefaultUpdatesDirectory,
        ExportDirectory = AppPaths.DefaultExportDirectory,
        EnforceAdminAcl = true,
        VerifySelfSignature = true,
        VerifyInstallDirectory = dir => InstallDestinationPolicy.Check(dir),
        RunSchtasks = RunSystemSchtasks,
    };

    private static int RunSystemSchtasks(IReadOnlyList<string> args)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe")) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) start.ArgumentList.Add(a);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("schtasks.exe could not be started.");
        if (!process.WaitForExit(60_000)) { process.Kill(); return -1; }
        return process.ExitCode;
    }
}

/// <summary>Where the IPC session's catalog came from. Only an accepted <see cref="VerifiedCatalogStore"/> catalog may ever run live.</summary>
public enum CatalogProvenance { VerifiedCatalogStore, BundledEntries, FailedClosed }

/// <summary>The catalog an IPC session serves, with its provenance.</summary>
public sealed record ActiveCatalog(IEngineCatalog Catalog, CatalogProvenance Provenance);

/// <summary>
/// Closed, approved elevated entry points for <c>Revifox.Engine.Host.exe</c> (spec §9/§11/§18, threats T1/T11/T14/T18).
/// Never accepts arbitrary commands, paths, registry keys, services, or live-mutation flags over IPC.
/// </summary>
[SupportedOSPlatform("windows")]
public static class EngineHostRunner
{
    public const int ExitOk = 0;
    public const int ExitSecurityOrRuntimeError = 1;
    public const int ExitInvalidArguments = 2;
    public const int ExitPartialConflict = 3;
    public const int ExitPortableRefused = 4;

    public const string UninstallRevertAuditFileName = "uninstall-revert-last.json";

    /// <summary>Admin-only flag file (engine data directory) that is the ONLY switch for live apply. Set by <c>--set-apply-optin</c>, never over IPC.</summary>
    public const string ApplyOptInFileName = "apply-optin.json";

    public static async Task<int> RunAsync(
        string[] args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(env);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        // Enforce installed-mode boundary unconditionally (spec §11: portable mode is diagnosis-only).
        if (AppPaths.DetectRuntimeMode(env.ProcessPath, env.TrustedInstallRoots) != RuntimeMode.Installed)
        {
            stderr.WriteLine("Refused: Revifox.Engine.Host must run from a trusted Program Files installation (portable mode is diagnosis-only).");
            return ExitPortableRefused;
        }

        if (env.VerifyInstallDirectory?.Invoke(Path.GetDirectoryName(Path.GetFullPath(env.ProcessPath!))!) is { } unsafeFolder)
        {
            stderr.WriteLine("Refused: " + unsafeFolder);
            return ExitPortableRefused;
        }

        if (args.Length == 0)
        {
            stderr.WriteLine("Usage: Revifox.Engine.Host <--ipc-session | --set-apply-optin | --register-watcher-task | --uninstall-revert | --catalog-sync | --update-recover | --update-apply-staged> [options]");
            return ExitInvalidArguments;
        }

        var verb = args[0];
        var tail = args.Length > 1 ? args[1..] : [];

        try
        {
            return verb switch
            {
                "--ipc-session" => await RunIpcSessionAsync(tail, env, stdout, stderr, ct).ConfigureAwait(false),
                "--set-apply-optin" => RunSetApplyOptIn(tail, env, stdout, stderr),
                "--register-watcher-task" => RunRegisterWatcherTask(tail, env, stdout, stderr),
                "--uninstall-revert" => RunUninstallRevert(tail, env, stdout, stderr),
                "--catalog-sync" => RunCatalogSync(tail, env, stdout, stderr),
                "--update-recover" => RunUpdateRecover(tail, env, stdout, stderr),
                "--update-apply-staged" => RunUpdateApplyStaged(tail, env, stdout, stderr),
                _ => RejectUnknownCommand(verb, stderr),
            };
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or JournalTamperedException or InvalidOperationException or IOException or XmlException)
        {
            stderr.WriteLine("error: " + ex.Message);
            return ExitSecurityOrRuntimeError;
        }
    }

    private static int RejectUnknownCommand(string verb, TextWriter stderr)
    {
        stderr.WriteLine($"Refused unknown or unapproved engine host command '{verb}'.");
        return ExitInvalidArguments;
    }

    private static async Task<int> RunIpcSessionAsync(
        string[] args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        string? pipeName = null;
        string? userSid = null;
        int? sessionId = null;
        int idleTimeoutSeconds = 300;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--user-sid" when i + 1 < args.Length:
                    userSid = args[++i];
                    break;
                case "--session-id" when i + 1 < args.Length && int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var sid):
                    sessionId = sid;
                    break;
                case "--idle-timeout-seconds" when i + 1 < args.Length
                    && int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var timeout)
                    && timeout is >= 1 and <= 300:
                    idleTimeoutSeconds = timeout;
                    break;
                default:
                    stderr.WriteLine($"Refused invalid or unapproved --ipc-session option '{args[i]}'.");
                    return ExitInvalidArguments;
            }
        }

        if (string.IsNullOrWhiteSpace(pipeName) || string.IsNullOrWhiteSpace(userSid) || sessionId is null || sessionId < 0)
        {
            stderr.WriteLine("--ipc-session requires --pipe <name> --user-sid <sid> --session-id <int>.");
            return ExitInvalidArguments;
        }

        try { _ = new SecurityIdentifier(userSid); }
        catch (ArgumentException)
        {
            stderr.WriteLine("Invalid --user-sid value.");
            return ExitInvalidArguments;
        }

        var installDir = Path.GetDirectoryName(Path.GetFullPath(env.ProcessPath!))!;
        var adminDir = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl);
        var trust = EngineHostTrustConfig.LoadFromAdminDirectory(adminDir);
        var verifier = env.CreateSignatureVerifier?.Invoke(trust)
            ?? new WinVerifyTrustSignatureVerifier(trust.PublisherSha256Thumbprints);

        // L3: verify our own Authenticode signature and pinned publisher thumbprint before serving privileged IPC.
        if (env.VerifySelfSignature && !verifier.IsSignedByUs(env.ProcessPath!))
        {
            stderr.WriteLine("Refused: Revifox.Engine.Host failed self-signature verification.");
            return ExitSecurityOrRuntimeError;
        }

        using var journal = adminDir.OpenAuthenticatedJournal();
        var active = LoadActiveCatalog(installDir, env, trust, stdout);

        // H1: run crash recovery against the real (or test-injected) system adapter before accepting any IPC request.
        var callerIsEngineUser = string.Equals(WindowsIdentity.GetCurrent().User?.Value ?? "", userSid, StringComparison.OrdinalIgnoreCase);
        ISystemAdapter? customAdapter = env.CreateSystemAdapter?.Invoke();
        ITargetEnumerator? customTargets = env.CreateTargetEnumerator?.Invoke() ?? customAdapter as ITargetEnumerator;
        WindowsSystemAdapter? liveWinAdapter = customAdapter is null ? new WindowsSystemAdapter(callerIsEngineUser: callerIsEngineUser) : null;
        var recoveryAdapter = customAdapter ?? liveWinAdapter!;
        var recoveryReport = Recovery.Run(journal, recoveryAdapter);
        stdout.WriteLine($"recovery: {recoveryReport.Summary}");

        void ExportAppliedSummary()
        {
            if (!string.IsNullOrWhiteSpace(env.ExportDirectory))
                _ = AppliedChangesExporter.TryExport(journal, env.ExportDirectory, active.Catalog, env.Clock?.Invoke(), env.EnforceAdminAcl);
        }
        if (recoveryReport.InterruptedBatches > 0) ExportAppliedSummary();

        // Live only when the admin opt-in flag is on AND the catalog is a verified store catalog; no CLI flag or IPC message can change it.
        var (live, modeReason) = DecideApplyMode(ReadApplyOptIn(adminDir), active.Provenance);
        stdout.WriteLine($"apply-mode: {modeReason}");
        // Re-read per request: switching the flag OFF stops further writes on this connection; switching it ON mid-session never makes it live.
        var handler = WindowsEngineFactory.CreateRequestHandler(
            journal,
            active.Catalog,
            adapter: liveWinAdapter,
            dependencies: env.CreateDependencyProbe?.Invoke(),
            callerUserSid: userSid,
            liveApply: live,
            optInStillOn: () => ReadApplyOptIn(adminDir),
            customAdapter: customAdapter,
            customTargets: customTargets,
            startupRecovery: recoveryReport,
            onJournalMutated: ExportAppliedSummary);
        var identityProvider = env.CallerIdentityProvider ?? new WindowsCallerIdentityProvider();

        var server = new NamedPipeIpcServer(
            new PipeServerOptions
            {
                PipeName = pipeName,
                LaunchingUserSid = userSid,
                LaunchingSessionId = sessionId.Value,
                AllowedImageRoots = [installDir],
                ServerIdleTimeout = TimeSpan.FromSeconds(idleTimeoutSeconds),
                ExitWhenSessionEnds = true,
            },
            handler,
            identityProvider,
            verifier);

        server.Rejected += v => stderr.WriteLine($"ipc-rejected: {v}");
        stdout.WriteLine($"ipc-listening: {pipeName}");
        await stdout.FlushAsync(ct).ConfigureAwait(false);

        var end = await server.RunAsync(ct).ConfigureAwait(false);
        stdout.WriteLine($"ipc-ended: {end}");
        return ExitOk;
    }

    /// <summary>Live apply needs BOTH the admin opt-in flag and an accepted verified-store catalog; every other combination stays dry-run.</summary>
    public static (bool Live, string Reason) DecideApplyMode(bool optInOn, CatalogProvenance provenance) =>
        !optInOn ? (false, "dry-run (apply opt-in off)")
        : provenance switch
        {
            CatalogProvenance.VerifiedCatalogStore => (true, "live (apply opt-in on, verified catalog)"),
            CatalogProvenance.BundledEntries => (false, "dry-run (bundled catalog)"),
            _ => (false, "dry-run (catalog failed closed)"),
        };

    /// <summary>Reads the admin-only opt-in flag. Missing, unreadable or malformed means OFF (fail closed to dry-run).</summary>
    public static bool ReadApplyOptIn(AdminDataDirectory adminDir)
    {
        ArgumentNullException.ThrowIfNull(adminDir);
        var path = adminDir.GetFilePath(ApplyOptInFileName);
        if (!File.Exists(path)) return false;
        try
        {
            return JsonSerializer.Deserialize(File.ReadAllBytes(path), EngineHostJsonContext.Default.ApplyOptInRecord)?.Enabled == true;
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Setup's registration of the delayed LOCAL SERVICE watcher: the shipped task definition, pointed at the watcher next to this host, audited, then
    /// handed to schtasks from a file only administrators can write. Takes no options, so a caller cannot choose the program or the definition.
    /// </summary>
    private static int RunRegisterWatcherTask(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (args.Length != 0)
        {
            stderr.WriteLine("Refused: --register-watcher-task takes no options.");
            return ExitInvalidArguments;
        }

        var installDir = Path.GetDirectoryName(Path.GetFullPath(env.ProcessPath!))!;
        var task = XDocument.Parse(File.ReadAllText(Path.Combine(installDir, "task", "RevifoxWatcherTask.xml")));
        task.Descendants().Single(e => e.Name.LocalName == "Command").Value = Path.Combine(installDir, AppPaths.WatcherExeName);
        var xml = task.Declaration + Environment.NewLine + task;
        var audit = WatcherTaskSpec.AuditTaskXml(xml, [installDir]);
        if (!audit.IsCompliant)
        {
            stderr.WriteLine("Refused watcher task definition: " + string.Join(" ", audit.Violations));
            return ExitSecurityOrRuntimeError;
        }

        var file = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl).GetFilePath("watcher-task-" + Guid.NewGuid().ToString("N") + ".xml");
        try
        {
            File.WriteAllText(file, xml, Encoding.Unicode); // the definition declares UTF-16
            var exit = (env.RunSchtasks ?? throw new InvalidOperationException("No task scheduler is available."))(["/Create", "/TN", WatcherTaskSpec.TaskName, "/XML", file, "/F"]);
            if (exit != 0)
            {
                stderr.WriteLine($"Task Scheduler refused the watcher task (exit {exit}).");
                return ExitSecurityOrRuntimeError;
            }
        }
        finally { File.Delete(file); }

        stdout.WriteLine("Watcher task registered.");
        return ExitOk;
    }

    private static int RunSetApplyOptIn(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        bool? on = null;
        var userConfirmed = false;
        foreach (var a in args)
        {
            switch (a)
            {
                case "on" when on is null: on = true; break;
                case "off" when on is null: on = false; break;
                case "--user-confirmed" when !userConfirmed: userConfirmed = true; break;
                default:
                    stderr.WriteLine($"Refused invalid --set-apply-optin option '{a}'.");
                    return ExitInvalidArguments;
            }
        }

        if (on is null || !userConfirmed)
        {
            stderr.WriteLine("Refused: --set-apply-optin requires <on|off> and explicit --user-confirmed.");
            return ExitInvalidArguments;
        }

        var adminDir = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl);
        var path = adminDir.GetFilePath(ApplyOptInFileName);
        if (on.Value)
        {
            // Atomic: write a sibling temp file inside the same verified admin-only directory, flush, then rename over the flag.
            var tmp = adminDir.GetFilePath(ApplyOptInFileName + ".tmp");
            var record = new ApplyOptInRecord { Enabled = true, SetUtc = (env.Clock?.Invoke() ?? DateTimeOffset.UtcNow).ToString("O", CultureInfo.InvariantCulture) };
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(JsonSerializer.SerializeToUtf8Bytes(record, EngineHostJsonContext.Default.ApplyOptInRecord));
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, path, overwrite: true);
        }
        else if (File.Exists(path))
        {
            File.Delete(path);
        }

        stdout.WriteLine($"apply-optin: {(on.Value ? "on" : "off")}");
        return ExitOk;
    }

    private static int RunUninstallRevert(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        var apply = false;
        var userConfirmed = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dry-run":
                    apply = false;
                    break;
                case "--apply":
                    apply = true;
                    break;
                case "--user-confirmed":
                    userConfirmed = true;
                    break;
                default:
                    stderr.WriteLine($"Refused unknown --uninstall-revert option '{args[i]}'.");
                    return ExitInvalidArguments;
            }
        }

        if (apply && !userConfirmed)
        {
            stderr.WriteLine("Refused: --uninstall-revert --apply requires explicit --user-confirmed opt-in.");
            return ExitInvalidArguments;
        }

        // L4: dry-run whenever --apply was not explicitly passed (and --apply already required --user-confirmed above).
        var effectiveDryRun = !apply;
        var adminDir = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl);
        using var journal = adminDir.OpenAuthenticatedJournal();

        WindowsSystemAdapter? ownedAdapter = null;
        ISystemAdapter adapter;
        ITargetEnumerator targets;
        if (env.CreateSystemAdapter is not null && env.CreateTargetEnumerator is not null)
        {
            adapter = env.CreateSystemAdapter();
            targets = env.CreateTargetEnumerator();
        }
        else
        {
            ownedAdapter = new WindowsSystemAdapter();
            adapter = ownedAdapter;
            targets = ownedAdapter;
        }

        // H1: recover any interrupted operations before evaluating or reverting changes on uninstall.
        var recoveryReport = Recovery.Run(journal, adapter);
        if (recoveryReport.InterruptedBatches > 0)
            stdout.WriteLine($"recovery: {recoveryReport.Summary}");

        var dependencies = env.CreateDependencyProbe?.Invoke() ?? new WindowsDependencyProbe();
        var summary = UninstallRevertCoordinator.Execute(
            journal,
            adapter,
            targets,
            dependencies,
            dryRun: effectiveDryRun,
            userConfirmedRevert: userConfirmed);

        if (summary.ExecutedLive && !string.IsNullOrWhiteSpace(env.ExportDirectory))
            _ = AppliedChangesExporter.TryExport(journal, env.ExportDirectory, catalog: null, nowUtc: env.Clock?.Invoke(), enforceAdminAcl: env.EnforceAdminAcl);

        var audit = new UninstallRevertAuditRecord
        {
            ExecutedLive = summary.ExecutedLive,
            AllRevertedCleanly = summary.AllRevertedCleanly,
            TotalJournaledChanges = summary.TotalJournaledChanges,
            RevertedOrAlreadyCleanCount = summary.RevertedOrAlreadyCleanCount,
            LeftUnchangedReasons = summary.LeftUnchangedReasons,
            StatusMessage = summary.StatusMessage,
        };

        var auditPath = adminDir.GetFilePath(UninstallRevertAuditFileName);
        var json = JsonSerializer.SerializeToUtf8Bytes(audit, EngineHostJsonContext.Default.UninstallRevertAuditRecord);
        File.WriteAllBytes(auditPath, json);

        stdout.WriteLine(summary.StatusMessage);
        if (!effectiveDryRun && !summary.AllRevertedCleanly)
            return ExitPartialConflict;

        return ExitOk;
    }

    private static int RunUpdateRecover(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        string? installedVersion = null;
        long? installedMonotonic = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--installed-version" when i + 1 < args.Length:
                    installedVersion = args[++i];
                    break;
                case "--installed-monotonic" when i + 1 < args.Length
                    && long.TryParse(args[++i], NumberStyles.None, CultureInfo.InvariantCulture, out var m)
                    && m > 0:
                    installedMonotonic = m;
                    break;
                default:
                    stderr.WriteLine($"Refused invalid --update-recover option '{args[i]}'.");
                    return ExitInvalidArguments;
            }
        }

        if (string.IsNullOrWhiteSpace(installedVersion) || installedMonotonic is null)
        {
            stderr.WriteLine("--update-recover requires --installed-version <ver> --installed-monotonic <n>.");
            return ExitInvalidArguments;
        }

        var manager = CreateUpdateManager(env);
        var report = manager.RecoverFromInterruption(installedVersion, installedMonotonic.Value);
        stdout.WriteLine($"update-recover: needed={report.NeededRecovery} preserved={report.OldVersionPreserved} stage={report.ResultingStage} summary={report.Summary}");
        return ExitOk;
    }

    private static int RunCatalogSync(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (args.Length != 0)
        {
            stderr.WriteLine("Refused: --catalog-sync takes no options.");
            return ExitInvalidArguments;
        }

        var installDir = Path.GetDirectoryName(Path.GetFullPath(env.ProcessPath!))!;
        var adminDir = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl);
        var trust = EngineHostTrustConfig.LoadFromAdminDirectory(adminDir);
        var active = LoadActiveCatalog(installDir, env, trust, stdout);
        return active.Provenance == CatalogProvenance.FailedClosed ? ExitSecurityOrRuntimeError : ExitOk;
    }

    private static int RunUpdateApplyStaged(
        ReadOnlySpan<string> args,
        EngineHostEnvironment env,
        TextWriter stdout,
        TextWriter stderr)
    {
        bool apply = false;
        bool explicitOptIn = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dry-run":
                    apply = false;
                    break;
                case "--apply":
                    apply = true;
                    break;
                case "--explicit-opt-in":
                    explicitOptIn = true;
                    break;
                default:
                    stderr.WriteLine($"Refused invalid --update-apply-staged option '{args[i]}'.");
                    return ExitInvalidArguments;
            }
        }

        var manager = CreateUpdateManager(env);
        var runner = env.InstallerRunner ?? new MsiExecInstallerRunner();
        var result = manager.ApplyStagedUpdate(runner, dryRun: !apply, explicitOptIn: explicitOptIn);
        stdout.WriteLine($"update-apply: {result.Outcome} {result.Reason}");
        return result.Outcome is UpdateOutcome.DryRunVerified or UpdateOutcome.Applied ? ExitOk : ExitSecurityOrRuntimeError;
    }

    /// <summary>The installer ships the signed catalog bundle here, under the install directory.</summary>
    public static readonly string ShippedBundleSubfolder = Path.Combine("catalog", "signed");

    /// <summary>
    /// Reads a signed catalog bundle from a local directory without requiring any external server.
    /// </summary>
    internal static bool TryReadBundleDirectory(string sourceDir, out CatalogBundle? bundle)
    {
        bundle = null;
        if (string.IsNullOrWhiteSpace(sourceDir) || !Directory.Exists(sourceDir)) return false;
        var keyListPath = Path.Combine(sourceDir, CatalogFiles.KeyList);
        var manifestPath = Path.Combine(sourceDir, CatalogFiles.Manifest);
        var catalogPath = Path.Combine(sourceDir, Revifox.Catalog.Manifest.CatalogArtifactName);
        if (!File.Exists(keyListPath) || !File.Exists(manifestPath) || !File.Exists(catalogPath)) return false;

        byte[] Read(string p) => File.ReadAllBytes(p);
        byte[]? Optional(string name)
        {
            var p = Path.Combine(sourceDir, name);
            return File.Exists(p) ? Read(p) : null;
        }

        bundle = new CatalogBundle(
            Read(keyListPath),
            Read(manifestPath),
            Optional(CatalogFiles.Timestamp),
            Optional(CatalogFiles.Revocations),
            new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Revifox.Catalog.Manifest.CatalogArtifactName] = Read(catalogPath) });
        return true;
    }

    /// <summary>
    /// E5: Verifies and stores the shipped signed catalog on clean install, AND atomically upgrades an intact older
    /// stored catalog when a newer signed catalog ships (e.g. after an app upgrade).
    /// Security invariants:
    /// <list type="bullet">
    ///   <item>A tampered or corrupted stored catalog is NEVER overwritten (fails closed).</item>
    ///   <item>Older or same-version shipped catalogs are rejected / ignored (downgrade &amp; replay prevention).</item>
    ///   <item>Invalid signatures, wrong keys, bad hashes, or interrupted writes keep the previous good catalog intact.</item>
    /// </list>
    /// </summary>
    private static void SyncShippedCatalog(string installDir, EngineHostEnvironment env, byte[] rootKey, DateTimeOffset now, TextWriter stdout)
    {
        var source = Path.Combine(installDir, ShippedBundleSubfolder);
        if (!Directory.Exists(source)) return;
        try
        {
            var disk = new DiskCatalogDirectory(env.CatalogDirectory);
            var hasStoredSlot = disk.SlotExists(CatalogStore.Current) || disk.SlotExists(CatalogStore.Previous);
            var store = new CatalogStore(disk, env.EngineVersion, rootKey);

            if (!hasStoredSlot)
            {
                if (!TryReadBundleDirectory(source, out var seedBundle) || seedBundle is null) return;
                var seedResult = store.Update(seedBundle, now);
                stdout.WriteLine($"catalog-seed: {seedResult.Verification.Status} reason={seedResult.Verification.Reason} stored={seedResult.Swapped}");
                return;
            }

            // Existing store must verify intact before any upgrade is considered: never overwrite a tampered store. A signed, intact
            // catalog that only fails this build's newer lint rules is intact too, and replacing it is the only way out of failing closed.
            var existing = store.Load(now);
            var intactVersion = existing is { IsAccepted: true, Catalog: not null }
                ? existing.NewState?.HighestAcceptedVersion ?? existing.Catalog.Version
                : store.VersionOutdatedByLint(now);
            if (intactVersion is not { } storedVersion) return;

            if (!TryReadBundleDirectory(source, out var candidateBundle) || candidateBundle is null) return;

            if (!TryPeekCatalogVersion(candidateBundle, out var shippedVersion) || shippedVersion <= storedVersion)
                return;

            var upgradeResult = store.Update(candidateBundle, now);
            stdout.WriteLine($"catalog-upgrade: {upgradeResult.Verification.Status} reason={upgradeResult.Verification.Reason} stored={upgradeResult.Swapped} ioFailed={upgradeResult.IoFailed} from={storedVersion} to={shippedVersion}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            stdout.WriteLine($"catalog-seed: failed {ex.GetType().Name}");
        }
    }

    private static bool TryPeekCatalogVersion(CatalogBundle bundle, out long version)
    {
        version = 0;
        if (!bundle.Artifacts.TryGetValue(Revifox.Catalog.Manifest.CatalogArtifactName, out var bytes)) return false;
        try
        {
            using var doc = JsonDocument.Parse(bytes);
            return doc.RootElement.TryGetProperty("version", out var v) && v.TryGetInt64(out version) && version > 0;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Applies a locally staged signed catalog bundle to the verified store (E5).
    /// Rejects tampering, invalid signatures, downgrades, replays, and incompatible engine versions while preserving
    /// the last known good catalog atomically.
    /// </summary>
    public static StoreUpdateResult ApplySignedCatalogBundle(
        CatalogBundle candidate,
        EngineHostEnvironment env,
        EngineHostTrustConfig trust,
        TextWriter stdout)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(env);
        ArgumentNullException.ThrowIfNull(trust);
        var now = env.Clock?.Invoke() ?? DateTimeOffset.UtcNow;
        var rootKey = trust.GetRootPublicKeyBytes();
        if (rootKey.Length == 0)
            return new StoreUpdateResult(new VerificationResult(VerificationStatus.Rejected, VerificationReason.None, [], null, [], [], [], null), false, false);

        var disk = new DiskCatalogDirectory(env.CatalogDirectory);
        var store = new CatalogStore(disk, env.EngineVersion, rootKey);
        if (disk.SlotExists(CatalogStore.Current) || disk.SlotExists(CatalogStore.Previous))
        {
            var existing = store.Load(now);
            if (existing is not { IsAccepted: true })
            {
                stdout.WriteLine("catalog-update: refused (stored catalog failed integrity verification)");
                return new StoreUpdateResult(new VerificationResult(VerificationStatus.Rejected, VerificationReason.ArtifactHashMismatch, [], null, [], [], [], null), false, false);
            }
        }

        var result = store.Update(candidate, now);
        stdout.WriteLine($"catalog-update: {result.Verification.Status} reason={result.Verification.Reason} stored={result.Swapped} ioFailed={result.IoFailed}");
        return result;
    }

    /// <summary>
    /// Loads the active engine catalog for IPC sessions. With a pinned root key, syncs the installer's shipped signed bundle
    /// (<see cref="SyncShippedCatalog"/>) on clean install or version upgrade. Then:
    /// <list type="number">
    ///   <item>When a pinned root key is configured and <see cref="CatalogStore"/> has a verified stored catalog
    ///   (<c>current</c> or <c>previous</c>), loads and re-verifies it offline (preserving signature, compatibility,
    ///   revocation, and freshness checks — expired key lists remain usable offline via acceptance-time verification).</item>
    ///   <item>If <see cref="CatalogStore"/> slots exist on disk but fail re-verification (e.g., tampering or unprovable
    ///   newer revocations), fails closed with an empty catalog instead of silently downgrading to bundled files.</item>
    ///   <item>If no verified catalog update has been stored yet, loads the bundled reviewed catalog entries.</item>
    /// </list>
    /// The provenance decides whether the session may run live (<see cref="DecideApplyMode"/>): only <see cref="CatalogProvenance.VerifiedCatalogStore"/> can.
    /// Every returned catalog still passes <see cref="InMemoryEngineCatalog"/> re-linting and preserves all execution gates.
    /// </summary>
    public static ActiveCatalog LoadActiveCatalog(
        string installDir,
        EngineHostEnvironment env,
        EngineHostTrustConfig trust,
        TextWriter stdout)
    {
        var now = env.Clock?.Invoke() ?? DateTimeOffset.UtcNow;
        var rootKey = trust.GetRootPublicKeyBytes();
        if (rootKey.Length > 0) SyncShippedCatalog(installDir, env, rootKey, now, stdout);
        if (rootKey.Length > 0 && Directory.Exists(env.CatalogDirectory))
        {
            var disk = new DiskCatalogDirectory(env.CatalogDirectory);
            var hasStoredSlot = disk.SlotExists(CatalogStore.Current) || disk.SlotExists(CatalogStore.Previous);
            if (hasStoredSlot)
            {
                var store = new CatalogStore(disk, env.EngineVersion, rootKey);
                var loaded = store.Load(now);
                if (loaded is { IsAccepted: true, Catalog: not null })
                {
                    var stale = loaded.Warnings.Contains(VerificationWarning.CatalogFreshnessUnconfirmed);
                    stdout.WriteLine($"catalog-loaded: source=VerifiedCatalogStore version={loaded.NewState?.HighestAcceptedVersion ?? loaded.Catalog.Version} entries={loaded.Catalog.Entries.Count} freshnessUnconfirmed={stale}");
                    return new ActiveCatalog(new InMemoryEngineCatalog(loaded.Catalog), CatalogProvenance.VerifiedCatalogStore);
                }

                // Fail closed: never downgrade back to bundled entries when a verified store slot was tampered or invalid.
                stdout.WriteLine("catalog-loaded: source=VerifiedCatalogStoreFailedClosed entries=0");
                return new ActiveCatalog(new InMemoryEngineCatalog([]), CatalogProvenance.FailedClosed);
            }
        }

        var entriesDir = Path.Combine(installDir, "catalog", "entries");
        IReadOnlyList<CatalogEntry> bundled = Directory.Exists(entriesDir)
            ? WindowsEngineFactory.LoadCatalogEntries(entriesDir)
            : [];
        stdout.WriteLine($"catalog-loaded: source=BundledEntries entries={bundled.Count}");
        return new ActiveCatalog(new InMemoryEngineCatalog(bundled), CatalogProvenance.BundledEntries);
    }

    private static AppUpdateManager CreateUpdateManager(EngineHostEnvironment env)
    {
        var adminDir = new AdminDataDirectory(env.EngineDataDirectory, enforceAdminAcl: env.EnforceAdminAcl);
        var trust = EngineHostTrustConfig.LoadFromAdminDirectory(adminDir);
        var verifier = env.CreateSignatureVerifier?.Invoke(trust)
            ?? new WinVerifyTrustSignatureVerifier(trust.PublisherSha256Thumbprints);
        return new AppUpdateManager(
            env.UpdatesDirectory,
            verifier,
            pinnedRootPublicKey: trust.GetRootPublicKeyBytes(),
            msiInspector: env.MsiInspector ?? new WindowsMsiPackageInspector(),
            expectedUpgradeCode: trust.ExpectedUpgradeCode,
            enforceAdminAcl: env.EnforceAdminAcl);
    }
}
