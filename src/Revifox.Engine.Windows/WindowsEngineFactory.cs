using Revifox.Catalog;
using Revifox.Engine.Ipc;

namespace Revifox.Engine.Windows;

/// <summary>
/// Authoritative Windows composition root for the M6 engine side (M6-1 + M6-2 + M6-4 + M6-5).
/// <para>
/// Security &amp; safety boundaries:
/// <list type="bullet">
/// <item>Defaults strictly to <c>DryRun = true, ExplicitOptIn = false</c>; only the engine host's explicit <c>liveApply</c> decision changes that.</item>
/// <item>Re-lints every catalog entry via <see cref="InMemoryEngineCatalog"/>.</item>
/// <item>Never references user-file quarantine (<c>Revifox.Quarantine*</c>), keeping user files strictly non-elevated (T14).</item>
/// </list>
/// </para>
/// </summary>
public static class WindowsEngineFactory
{
    /// <summary>Loads all reviewed catalog entry JSON files from <paramref name="entriesDirectory"/> in deterministic order.</summary>
    public static IReadOnlyList<CatalogEntry> LoadCatalogEntries(string entriesDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(entriesDirectory);
        var entries = new List<CatalogEntry>();
        foreach (var file in Directory.EnumerateFiles(entriesDirectory, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var cat = CatalogJson.Deserialize(File.ReadAllText(file));
            entries.AddRange(cat.Entries);
        }
        return entries;
    }

    /// <summary>
    /// Creates an IPC <see cref="RequestHandler"/> wired with the real Windows adapter, dependency probe, restore-point gate,
    /// preflight probes, and re-linted catalog. Dry-run is enforced by default unless <paramref name="settings"/> explicitly
    /// overrides both <c>DryRun = false</c> and <c>ExplicitOptIn = true</c> (which still requires per-entry <c>DevPcValidated</c>).
    /// <paramref name="liveApply"/> is the engine host's own decision (admin opt-in flag AND a verified catalog); it only shapes the default
    /// settings and is ignored when <paramref name="settings"/> is given. Nothing received over IPC can reach it. <paramref name="optInStillOn"/> is re-read per
    /// request and can only take live away (opt-in switched off while the session runs).
    /// </summary>
    public static RequestHandler CreateRequestHandler(
        ChangeJournal journal,
        IEngineCatalog catalog,
        EngineIpcSettings? settings = null,
        WindowsSystemAdapter? adapter = null,
        IDependencyProbe? dependencies = null,
        IRestorePointBackend? restorePointBackend = null,
        IPreflight? preflight = null,
        long? systemDriveTotalBytes = null,
        bool userApprovedEnablingSystemProtection = false,
        string? callerUserSid = null,
        bool liveApply = false,
        Func<bool>? optInStillOn = null,
        ISystemAdapter? customAdapter = null,
        ITargetEnumerator? customTargets = null,
        RecoveryReport? startupRecovery = null,
        Action? onJournalMutated = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(catalog);

        var env = settings is null ? WindowsPcEnvironment.Read() : null;
        var effectiveSettings = settings ?? new EngineIpcSettings
        {
            FeatureVersion = env!.FeatureVersion,
            Pc = env.Profile,
            DryRun = !liveApply,
            ExplicitOptIn = liveApply,
            OptInStillOn = optInStillOn,
        };

        var startupStore = new WindowsStartupEntryStore();
        // Discovered startup items need the launching user's SID (the pipe's caller policy only admits that user); without it every startup template fails closed.
        var startupBinding = string.IsNullOrEmpty(callerUserSid) ? null
            : new StartupBindingSource(startupStore, System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value ?? "", callerUserSid);
        // HKCU is the engine account's: with a known caller who is someone else, per-user settings and HKCU startup names are refused by the adapter.
        WindowsSystemAdapter? winAdapter = customAdapter is null ? (adapter ?? new WindowsSystemAdapter(startup: startupStore, callerIsEngineUser: startupBinding?.SameUser)) : null;
        var effectiveAdapter = customAdapter ?? winAdapter!;
        var effectiveTargets = customTargets ?? winAdapter ?? (customAdapter as ITargetEnumerator) ?? throw new ArgumentNullException(nameof(customTargets));
        var depProbe = dependencies ?? new WindowsDependencyProbe();
        var driveTotal = systemDriveTotalBytes ?? SafeSystemDriveTotalBytes();
        var rpGate = new RestorePointBatchGate(
            new RestorePointCoordinator(restorePointBackend ?? new WindowsRestorePointBackend()),
            driveTotal,
            userApprovedEnablingSystemProtection);
        var effectivePreflight = preflight ?? new Preflight(
            new WindowsFreeSpaceProbe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)),
            new WindowsBatteryProbe());

        return new RequestHandler(
            journal,
            effectiveAdapter,
            effectiveTargets,
            effectivePreflight,
            catalog,
            effectiveSettings,
            dependencies: depProbe,
            restorePoint: rpGate,
            startup: startupBinding,
            startupRecovery: startupRecovery,
            onJournalMutated: onJournalMutated);
    }

    private static long SafeSystemDriveTotalBytes()
    {
        try
        {
            var sysRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            return new DriveInfo(sysRoot).TotalSize;
        }
        catch
        {
            return 0;
        }
    }
}
