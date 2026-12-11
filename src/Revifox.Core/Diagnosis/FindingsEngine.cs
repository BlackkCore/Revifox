namespace Revifox.Core;

/// <summary>
/// Plain-language diagnosis findings as data (ids, keys, numbers; no UI prose, no names). Pure and deterministic.
/// Honesty rules:
/// <list type="bullet">
/// <item>Actionable only when the finding names a metric it can move AND that metric's sub-score is below 100 (a missing sub-score or no health result proves nothing, so it is not actionable).
/// A PC whose sub-scores are all healthy therefore never gets an Actionable finding.</item>
/// <item>Hardware limits are HardwareAdvice with Basis=Estimated and never Actionable; the engine only reads the score, it has no way to change it.</item>
/// <item>Missing, denied or invalid data never produces a finding that claims health or a problem; a DataGap finding names the source instead, but only for sources whose absence changes a verdict.</item>
/// <item>Managed PC (State=Managed): everything that would have been Actionable becomes DiagnosisOnly with PolicyControlled=true (the setting may belong to the organisation).</item>
/// <item>Cause labels come from the attribution verbatim; an inconsistent attribution is treated as Unknown, never upgraded.</item>
/// </list>
/// </summary>
public static class FindingsEngine
{
    private static readonly string[] None = [];

    public static IReadOnlyList<Finding> Evaluate(FindingsInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var list = new List<Finding>();
        var health = input.Health;
        // A sub-score only counts when it actually has a score; "not below 100" (healthy or unknown) never makes a finding actionable.
        bool NotHealthy(HealthScoreKind k) => health?.SubScores.FirstOrDefault(s => s.Kind == k) is { Score: < 100 };
        FindingActionability Act(bool metricNotHealthy) => metricNotHealthy ? FindingActionability.Actionable : FindingActionability.DiagnosisOnly;

        Startup(input, list, Act(NotHealthy(HealthScoreKind.Boot)));
        Apps(input, list);
        FreeSpace(input, list, Act(NotHealthy(HealthScoreKind.Storage)));
        Latency(input, list);
        Memory(input, list, Act(NotHealthy(HealthScoreKind.MemoryPressure)));
        Boot(input, list);
        Hardware(input, list);
        Step(input, list);
        if (input.Managed is { State: not ManagedPcState.Unmanaged } m)
            list.Add(Make("managed.pc", FindingKind.ManagedPc, FindingSeverity.Info, EvidenceBasis.ObservedCount, [FindingsKeys.ManagedState],
                [FindingFact.Tag("managed.state", m.State == ManagedPcState.Managed ? "managed" : "possiblyManaged")], policyControlled: true));

        if (input.Managed is { State: not ManagedPcState.Unmanaged })
            for (var i = 0; i < list.Count; i++)
                if (list[i].Actionability == FindingActionability.Actionable)
                    list[i] = list[i] with { Actionability = FindingActionability.DiagnosisOnly, PolicyControlled = true };

        // Severity descending, then id: a total order (ids are unique), so the result never depends on rule order.
        var sorted = list.OrderByDescending(f => f.Severity).ThenBy(f => f.Id, StringComparer.Ordinal).ToArray();
        return FindingsSuppression.Apply(sorted, input.Suppressions);
    }

    private static Finding Make(string id, FindingKind kind, FindingSeverity severity, EvidenceBasis basis, IReadOnlyList<string> evidence, IReadOnlyList<FindingFact> facts,
        string? metric = null, FindingActionability actionability = FindingActionability.DiagnosisOnly, EvidenceLabel? label = null, CauseLabel? cause = null, bool policyControlled = false)
        // EstimatedGain stays null: v0 has no evidence-based estimator, and a guessed gain would be a made-up number.
        => new(id, kind, severity, basis, evidence, facts, metric, actionability, null, false, label, cause, policyControlled);

    private static Finding Gap(string source, string id)
        => Make("datagap." + id, FindingKind.DataGap, FindingSeverity.Info, EvidenceBasis.ObservedCount, None, [FindingFact.Tag("gap.source", source)]);

    private static void Startup(FindingsInput i, List<Finding> list, FindingActionability actionability)
    {
        if (i.StartupItemCount is not { } n || n < 0) { list.Add(Gap(FindingsKeys.StartupCount, "startup.count")); return; }
        var baseline = FindingsBaselines.StartupBaseline(i.StorageClass);
        if (n <= baseline) return;
        list.Add(Make("startup.count.high", FindingKind.StartupLoad,
            n >= baseline * FindingsBaselines.StartupWarningMultiple ? FindingSeverity.Warning : FindingSeverity.Notice, EvidenceBasis.ObservedCount,
            [FindingsKeys.StartupCount], [FindingFact.Num("startup.count", n), FindingFact.Num("startup.baseline", baseline)],
            nameof(HealthScoreKind.Boot), actionability));
    }

    private static void Apps(FindingsInput i, List<Finding> list)
    {
        if (i.InstalledAppCount is { } n && n > FindingsBaselines.InstalledAppsNotable)
            list.Add(Make("apps.count.high", FindingKind.InstalledApps, FindingSeverity.Info, EvidenceBasis.ObservedCount,
                [FindingsKeys.AppCount], [FindingFact.Num("apps.count", n), FindingFact.Num("apps.notable", FindingsBaselines.InstalledAppsNotable)]));
    }

    private static void FreeSpace(FindingsInput i, List<Finding> list, FindingActionability actionability)
    {
        if (i.SystemDriveFreePercent is not { } p || !double.IsFinite(p) || p < 0 || p > 100) { list.Add(Gap(FindingsKeys.FreePercent, "storage.space")); return; }
        if (p >= HealthScoreBands.FreeSpaceHealthyPercent) return;
        list.Add(Make("storage.freespace.low", FindingKind.FreeSpace,
            p < FindingsBaselines.FreeSpaceWarningPercent ? FindingSeverity.Warning : FindingSeverity.Notice, EvidenceBasis.Measured,
            [FindingsKeys.FreePercent], [FindingFact.Num("storage.freePercent", p, "%"), FindingFact.Num("storage.freeHealthyPercent", HealthScoreBands.FreeSpaceHealthyPercent, "%")],
            nameof(HealthScoreKind.Storage), actionability));
    }

    // SSD classes only: an HDD's slow latency is hardware advice (see Hardware), judged against the same measurement.
    private static void Latency(FindingsInput i, List<Finding> list)
    {
        if (i.StorageClass is not (HealthScoreStorageClass.SataSsd or HealthScoreStorageClass.Nvme) || ValidNonNegative(i.SystemDriveLatencyMs) is not { } ms) return;
        var band = HealthScoreBands.ForStorage(i.StorageClass.Value).Latency;
        if (ms <= band.Healthy) return;
        list.Add(Make("storage.latency.high", FindingKind.DiskLatency, ms >= band.Poor ? FindingSeverity.Warning : FindingSeverity.Notice, EvidenceBasis.Measured,
            [FindingsKeys.LatencyMs], [FindingFact.Num("storage.latencyMs", ms, "ms"), FindingFact.Num("storage.latencyHealthyMs", band.Healthy, "ms")],
            nameof(HealthScoreKind.Storage)));
    }

    private static void Memory(FindingsInput i, List<Finding> list, FindingActionability actionability)
    {
        if (i.Memory is not { } m) { list.Add(Gap(FindingsKeys.CommitRatio, "memory.pressure")); return; }
        if (m.Level == MemoryPressureLevel.Normal) return;
        var high = m.Level == MemoryPressureLevel.High;
        list.Add(Make(high ? "memory.pressure.high" : "memory.pressure.elevated", FindingKind.MemoryPressure,
            high ? FindingSeverity.Warning : FindingSeverity.Notice, EvidenceBasis.Measured,
            [FindingsKeys.CommitRatio], [FindingFact.Num("memory.commitRatio", m.CommitRatio)], nameof(HealthScoreKind.MemoryPressure), actionability));
    }

    // The slow-boot symptom is diagnosis-only: it has no remedy of its own (startup.count.high carries the lever); a step change explains it when one was found.
    private static void Boot(FindingsInput i, List<Finding> list)
    {
        var sub = i.Health?.SubScores.FirstOrDefault(s => s.Kind == HealthScoreKind.Boot);
        if (sub?.Score is not { } score) { list.Add(Gap(FindingsKeys.BootSeconds, "boot")); return; }
        if (score >= 100) return;
        var facts = new List<FindingFact> { FindingFact.Num("boot.score", score) };
        if (sub.ObservedValue is { } s && double.IsFinite(s)) facts.Insert(0, FindingFact.Num("boot.seconds", s, "s"));
        // Information, never a warning: the score behind the threshold is not calibrated.
        list.Add(Make("boot.slow", FindingKind.BootTime, FindingSeverity.Info, EvidenceBasis.Measured,
            [FindingsKeys.BootSeconds], facts, nameof(HealthScoreKind.Boot)));
    }

    private static void Hardware(FindingsInput i, List<Finding> list)
    {
        HardwareAdvice(list, i.Disk, i);

        if (i.RamClass == FindingsBaselines.LowRamClass && i.Memory is { Level: MemoryPressureLevel.High } m)
            list.Add(Advice("hardware.ram.low", FindingSeverity.Notice, [FindingsKeys.CommitRatio], [FindingFact.Num("memory.commitRatio", m.CommitRatio)], null));

        if (i.Cpu is { Kind: HardwareFindingKind.ThermalThrottling } cpu)
            list.Add(Advice("hardware.thermal", FindingSeverity.Notice, cpu.Evidence, [], cpu.Label));

        if (i.Gpu is { } gpu && gpu.Kind is GpuFindingKind.VramPressure or GpuFindingKind.EngineSaturated)
            list.Add(Advice(gpu.Kind == GpuFindingKind.VramPressure ? "hardware.gpu.vram" : "hardware.gpu.engine", FindingSeverity.Notice, gpu.Evidence, [], gpu.Label));

        // Wear facts are only read when the source said Ok: AccessDenied / NotAvailable / ReadError mean "not measured", never "fine".
        if (i.Battery is { Status: SourceStatus.Ok, WearPercent: { } wear } && double.IsFinite(wear) && wear >= FindingsBaselines.BatteryWearNoticePercent)
            list.Add(Advice("hardware.battery.wear", wear >= FindingsBaselines.BatteryWearWarningPercent ? FindingSeverity.Warning : FindingSeverity.Notice,
                [FindingsKeys.BatteryWear], [FindingFact.Num("battery.wearPercent", wear, "%")], null));

        var worn = i.Drives?.Where(d => d.ReliabilityStatus == SourceStatus.Ok && d.WearPercentUsed is { } w && w >= FindingsBaselines.DriveWearNoticePercent)
            .Max(d => d.WearPercentUsed);
        if (worn is { } worst)
            list.Add(Advice("hardware.drive.wear", FindingSeverity.Notice, [FindingsKeys.DriveWear], [FindingFact.Num("drive.wearPercentUsed", worst, "%")], null));
    }

    // HDD system drive: quiet Info advice when it is only "it is an HDD"; Notice once a slow latency was measured. Never a score input.
    private static void HardwareAdvice(List<Finding> list, DiskFinding? disk, FindingsInput i)
    {
        // "It is an HDD" comes from the storage class or from the disk finding's HDD-only advice; a SlowDisk finding alone does not say what kind of drive it is.
        if (i.StorageClass != HealthScoreStorageClass.Hdd && disk is not { Kind: DiskFindingKind.HardwareAdvice }) return;
        var ms = ValidNonNegative(i.SystemDriveLatencyMs);
        var slow = disk is { Kind: DiskFindingKind.SlowDisk } || ms >= HealthScoreBands.Hdd.LatencyHealthy;

        var evidence = new List<string>(disk?.Evidence ?? None);
        var facts = new List<FindingFact>();
        if (ms is { } v) { facts.Add(FindingFact.Num("storage.latencyMs", v, "ms")); evidence.Add(FindingsKeys.LatencyMs); }
        // The label is the disk finding's own (null when there was none): the engine never invents evidence strength.
        list.Add(Advice("hardware.hdd.system-drive", slow ? FindingSeverity.Notice : FindingSeverity.Info, evidence.Distinct(StringComparer.Ordinal).ToArray(), facts,
            disk?.Label, slow ? nameof(HealthScoreKind.Boot) : null));
    }

    // Basis is always Estimated for advice (the remedy's benefit is an estimate); the measured trigger values travel as facts.
    private static Finding Advice(string id, FindingSeverity severity, IReadOnlyList<string> evidence, IReadOnlyList<FindingFact> facts, EvidenceLabel? label, string? metric = null)
        => Make(id, FindingKind.HardwareLimit, severity, EvidenceBasis.Estimated, evidence, facts, metric, FindingActionability.HardwareAdvice, label);

    private static void Step(FindingsInput i, List<Finding> list)
    {
        if (i.StepChange is not { } c) return;
        // Never upgrade: a missing or internally inconsistent attribution reads as Unknown.
        var a = i.Attribution is { IsConsistent: true } ok ? ok : null;
        var cause = a?.Label ?? CauseLabel.Unknown;
        var facts = new List<FindingFact>
        {
            FindingFact.Tag("step.direction", c.Direction == StepDirection.Degradation ? "degradation" : "improvement"),
            FindingFact.Num("step.beforeMedian", c.BeforeMedian, "s"),
            FindingFact.Num("step.afterMedian", c.AfterMedian, "s"),
            FindingFact.Num("step.delta", c.Delta, "s"),
            FindingFact.Tag("cause.label", cause switch { CauseLabel.Confirmed => "confirmed", CauseLabel.Suspected => "suspected", _ => "unknown" }),
        };
        // Cost and counts only: the item/candidate names stay in the attribution result the UI already holds.
        if (a is { Label: CauseLabel.Confirmed, DegradationTimeCostMs: { } cost }) facts.Add(FindingFact.Num("cause.timeCostMs", cost, "ms"));
        if (a is { Label: CauseLabel.Suspected }) facts.Add(FindingFact.Num("cause.candidateCount", a.CandidateCount));
        list.Add(Make("timeline.step.change", FindingKind.StepChange,
            c.Direction == StepDirection.Degradation ? FindingSeverity.Notice : FindingSeverity.Info, EvidenceBasis.Measured,
            a is null ? [FindingsKeys.BootStepChange] : [FindingsKeys.BootStepChange, FindingsKeys.BootCause], facts, cause: cause));
    }

    private static double? ValidNonNegative(double? v) => v is { } x && double.IsFinite(x) && x >= 0 ? x : null;
}
