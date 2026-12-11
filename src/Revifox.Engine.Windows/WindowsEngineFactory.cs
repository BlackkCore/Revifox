using Revifox.Catalog;
using Revifox.Engine.Ipc;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Engine.Windows;

/// <summary>
/// Authoritative Windows composition root for the engine side.
/// <para>
/// Security &amp; safety boundaries:
/// <list type="bullet">
/// <item>Defaults strictly to <c>DryRun = true, ExplicitOptIn = false</c>; only the engine host's explicit <c>liveApply</c> decision changes that.</item>
/// <item>Re-lints every catalog entry via <see cref="InMemoryEngineCatalog"/>.</item>
/// <item>Never references user-file quarantine (<c>Revifox.Quarantine*</c>), keeping user files strictly non-elevated.</item>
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
        bool allowLiveRecovery = false,
        Func<bool>? optInStillOn = null,
        Func<bool>? forwardCatalogStillCurrent = null,
        ISystemAdapter? customAdapter = null,
        ITargetEnumerator? customTargets = null,
        RecoveryReport? startupRecovery = null,
        Action? onJournalMutated = null,
        IProtectedConsentGate? consentGate = null,
        int callerSessionId = -1,
        long releaseEpoch = 1,
        long catalogEpoch = 0,
        long policyEpoch = 1,
        Func<DateTimeOffset>? clock = null,
        Func<string>? nextTransactionId = null,
        Func<(string FeatureVersion, PcProfile Profile)>? readPcEnvironment = null,
        IStartupEntryStore? startupStore = null,
        Func<WindowsPolicySecurityInventory?>? readPolicy = null,
        Func<DeviceInventorySnapshot?>? readDevices = null,
        Func<BootLogonIdentity?>? readStartupContext = null,
        Func<IReadOnlyList<StartupObservationRecord>>? readStartupObservations = null,
        IKillPoints? kill = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(catalog);

        var engineUserSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value ?? "";
        EngineIpcSettings effectiveSettings;
        if (settings is null)
        {
            (string FeatureVersion, PcProfile Profile) env;
            if (readPcEnvironment is not null)
            {
                env = readPcEnvironment();
            }
            else
            {
                var winEnv = WindowsPcEnvironment.Read();
                env = (winEnv.FeatureVersion, winEnv.Profile);
            }
            effectiveSettings = new EngineIpcSettings
            {
                FeatureVersion = env.FeatureVersion,
                Pc = env.Profile,
                DryRun = !liveApply,
                ExplicitOptIn = liveApply,
                AllowLiveRecovery = allowLiveRecovery || liveApply,
                OptInStillOn = optInStillOn,
                ForwardCatalogStillCurrent = forwardCatalogStillCurrent,
                // protected consent is ALWAYS mandatory on the production host factory composition.
                // When consentGate is null, RequestHandler fails closed via FailClosedConsentGate.Instance.
                RequireProtectedConsent = true,
                ConsentGate = consentGate,
                RequesterSid = callerUserSid ?? "",
                RequesterSessionId = callerSessionId,
                TargetAccountSid = callerUserSid ?? "",
                ElevatedActorSid = engineUserSid,
                ReleaseEpoch = releaseEpoch,
                CatalogEpoch = catalogEpoch,
                PolicyEpoch = policyEpoch,
                Clock = clock,
                NextTransactionId = nextTransactionId,
                RequireExactTupleAdmission = true,
                RequirePolicySafetyInventory = true,
                ReadForwardSafety = includeDevices =>
                {
                    var policy = readPolicy is null
                        ? WindowsPolicySecurityReader.Read(new WindowsRegistryReader(), actorScope: EvidenceScope.Machine)
                        : readPolicy();
                    return (policy, includeDevices ? readDevices?.Invoke() : null);
                },
            };
        }
        else
        {
            // Never allow the host factory to produce a live-capable handler with protected consent bypassed.
            var needsConsent = settings.LeavesDryRun || settings.AllowLiveRecovery == true || allowLiveRecovery;
            effectiveSettings = needsConsent
                ? settings with
                {
                    AllowLiveRecovery = settings.AllowLiveRecovery ?? (allowLiveRecovery || settings.LeavesDryRun),
                    RequireProtectedConsent = true,
                    ConsentGate = settings.ConsentGate ?? consentGate,
                    RequesterSid = string.IsNullOrWhiteSpace(settings.RequesterSid) ? (callerUserSid ?? "") : settings.RequesterSid,
                    RequesterSessionId = settings.RequesterSessionId < 0 ? callerSessionId : settings.RequesterSessionId,
                    TargetAccountSid = string.IsNullOrWhiteSpace(settings.TargetAccountSid) ? (callerUserSid ?? "") : settings.TargetAccountSid,
                    ElevatedActorSid = string.IsNullOrWhiteSpace(settings.ElevatedActorSid) ? engineUserSid : settings.ElevatedActorSid,
                    Clock = settings.Clock ?? clock,
                }
                : settings;
        }

        var effectiveStartupStore = startupStore ?? new WindowsStartupEntryStore(targetUserSid: callerUserSid ?? engineUserSid, engineUserSid: engineUserSid);
        // Discovered startup items need the launching user's SID (the pipe's caller policy only admits that user); without it every startup template fails closed.
        var startupBinding = string.IsNullOrEmpty(callerUserSid) ? null
            : new StartupBindingSource(effectiveStartupStore, engineUserSid, callerUserSid);
        // HKCU is the engine account's: with a known caller who is someone else, per-user settings and HKCU startup names are refused by the adapter.
        WindowsSystemAdapter? winAdapter = customAdapter is null ? (adapter ?? new WindowsSystemAdapter(startup: effectiveStartupStore, callerIsEngineUser: startupBinding?.SameUser)) : null;
        var effectiveAdapter = customAdapter ?? winAdapter!;
        var effectiveTargets = customTargets ?? winAdapter ?? (customAdapter as ITargetEnumerator) ?? throw new ArgumentNullException(nameof(customTargets));
        if (settings is null && readStartupContext is not null && readStartupObservations is not null)
            effectiveSettings = effectiveSettings with
            {
                ReadStartupCandidates = entries => ReadStartupCandidates(entries, effectiveStartupStore, effectiveAdapter,
                    readStartupContext, readStartupObservations, clock?.Invoke() ?? DateTimeOffset.UtcNow),
            };
        var depProbe = dependencies ?? new WindowsDependencyProbe(callerUserSid: callerUserSid, engineUserSid: engineUserSid);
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
            kill: kill,
            dependencies: depProbe,
            restorePoint: rpGate,
            startup: startupBinding,
            startupRecovery: startupRecovery,
            onJournalMutated: onJournalMutated);
    }

    private static IReadOnlyList<CandidateInput> ReadStartupCandidates(
        IReadOnlyList<CatalogEntry> entries, IStartupEntryStore store, ISystemAdapter adapter,
        Func<BootLogonIdentity?> readContext, Func<IReadOnlyList<StartupObservationRecord>> readObservations, DateTimeOffset now)
    {
        if (readContext() is not { HasTrustworthyBootAndLogon: true } context) return [];
        var observations = readObservations();
        if (observations.Count == 0) return [];
        var items = store.Enumerate();
        var candidates = new List<CandidateInput>();
        foreach (var entry in entries)
        {
            if (entry.Apply is not [DisableStartupEntry { State: EnabledState.Disabled } op]) continue;
            var matches = items.Where(item => StartupBinder.TargetIdFor(item.Token) == op.Entry.Value
                || string.Equals(item.Name, op.Entry.Value, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches is not [var item] || item.PublisherIsMicrosoft || item.PolicyControlled || item.State is null
                || store.Probe(item.Scope, item.Name) is not { RawApproval: { } raw } live || live.Fingerprint != item.Fingerprint
                || adapter.Detect(op).Fingerprint != item.Fingerprint)
                continue;

            var owner = EvidenceRecord.PseudonymousOwnerKey(raw.OwnerSid, item.Scope != RunScope.CurrentUser);
            var hive = StartupDiscoveryCollector.RunHiveAndView(item.Scope, owner);
            var source = item.Scope switch
            {
                RunScope.CurrentUser => StartupSource.RunKeyUser,
                RunScope.Machine64 => StartupSource.RunKeyMachine,
                _ => StartupSource.RunKey32,
            };
            var target = new TypedStartupTarget(item.Token, source, item.Scope, owner, hive,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", item.Name,
                EvidenceRecord.PrivacySafeFingerprint("startup-name|" + hive, item.Name),
                StartupDiscoveryCollector.CommandFingerprint(hive, live.Command), null,
                item.State == EnabledState.Enabled, EvidenceQuality.Reported);
            var evidence = StartupRuleEvaluator.FindCurrentObservation(target, context, observations, now);
            var finding = evidence is null ? null : StartupRuleEvaluator.Evaluate(evidence, observations, now);
            candidates.Add(new CandidateInput(entry, OptimizationDomain.BootStartup, item.Token, finding,
                IsAlreadyDesired: item.State == EnabledState.Disabled, LiveStartupTarget: target));
        }
        return candidates;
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
