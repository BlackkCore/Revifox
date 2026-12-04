namespace Revifox.Core;

public class FindingsEngineTests
{
    // ---- helpers ----
    private static readonly HealthScoreKind[] AllKinds = Enum.GetValues<HealthScoreKind>();

    private static HealthSubScore Sub(HealthScoreKind kind, int? score, double? observed = null) =>
        new(kind, score, HealthScoreModel.WeightOf(kind), HealthScoreConfidence.High, 0, observed, observed, null, null, 0, false);

    private static HealthScoreResult Health(int boot = 100, int storage = 100, int mem = 100, int resp = 100, int stab = 100, int bg = 100, double? bootSeconds = null,
        HealthScoreKind? missing = null)
    {
        var subs = new List<HealthSubScore>();
        foreach (var k in AllKinds)
        {
            int? s = k switch
            {
                HealthScoreKind.Boot => boot,
                HealthScoreKind.Storage => storage,
                HealthScoreKind.MemoryPressure => mem,
                HealthScoreKind.Responsiveness => resp,
                HealthScoreKind.Stability => stab,
                _ => bg,
            };
            subs.Add(Sub(k, k == missing ? null : s, k == HealthScoreKind.Boot ? bootSeconds : null));
        }
        return new HealthScoreResult(80, 6, false, subs, 3, HealthScoreModel.Version);
    }

    private static MemoryPressureResult Mem(MemoryPressureLevel l) => new(0.5, l);

    private static Finding? Get(IReadOnlyList<Finding> fs, string id) => fs.SingleOrDefault(f => f.Id == id);

    private static IReadOnlyList<Finding> Eval(FindingsInput i) => FindingsEngine.Evaluate(i);

    private static readonly DateTimeOffset T0 = new(2026, 11, 10, 8, 0, 0, TimeSpan.Zero);

    private static StepChange Step(StepDirection d = StepDirection.Degradation) =>
        new(T0.AddDays(1), T0, T0.AddDays(2), 60, d == StepDirection.Degradation ? 75 : 45, d == StepDirection.Degradation ? 15 : -15, d, 2);

    private static readonly TimelineEvent SomeEvent = new(T0, TimelineEventKind.SoftwareInstalled, "Contoso Sync Tool", null);

    private static AttributionResult Confirmed() => new(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, "Fabrikam Updater", 4200, [], 0);
    private static AttributionResult Suspected() => new(CauseLabel.Suspected, AttributionReason.RecordedEventsBeforeChange, null, null, [SomeEvent], 3);
    private static AttributionResult Unknown() => new(CauseLabel.Unknown, AttributionReason.NoRecordedEvent, null, null, [], 0);

    // ---- startup count: threshold per hardware class ----
    [Theory]
    [InlineData(HealthScoreStorageClass.Hdd, 8, false)]
    [InlineData(HealthScoreStorageClass.Hdd, 9, true)]
    [InlineData(HealthScoreStorageClass.SataSsd, 12, false)]
    [InlineData(HealthScoreStorageClass.SataSsd, 13, true)]
    [InlineData(HealthScoreStorageClass.Nvme, 15, false)]
    [InlineData(HealthScoreStorageClass.Nvme, 16, true)]
    [InlineData(null, 12, false)]
    [InlineData(null, 13, true)]
    public void Startup_ThresholdIsPerHardwareClass(HealthScoreStorageClass? cls, int count, bool expected)
        => Assert.Equal(expected, Get(Eval(new FindingsInput(StartupItemCount: count, StorageClass: cls)), "startup.count.high") is not null);

    [Theory]
    [InlineData(15, FindingSeverity.Notice)]
    [InlineData(16, FindingSeverity.Warning)]
    [InlineData(40, FindingSeverity.Warning)]
    public void Startup_WarningFromTwiceTheBaseline(int count, FindingSeverity expected)
        => Assert.Equal(expected, Get(Eval(new FindingsInput(StartupItemCount: count, StorageClass: HealthScoreStorageClass.Hdd)), "startup.count.high")!.Severity);

    [Theory]
    [InlineData(100, FindingActionability.DiagnosisOnly)]
    [InlineData(99, FindingActionability.Actionable)]
    [InlineData(0, FindingActionability.Actionable)]
    public void Startup_ActionableOnlyWhenBootSubScoreIsNotHealthy(int bootScore, FindingActionability expected)
    {
        var f = Get(Eval(new FindingsInput(Health: Health(boot: bootScore), StartupItemCount: 30)), "startup.count.high")!;
        Assert.Equal(expected, f.Actionability);
        Assert.Equal("Boot", f.MetricItCanMove);
        Assert.Equal(EvidenceBasis.ObservedCount, f.Basis);
    }

    [Fact]
    public void Startup_WithoutHealthResultOrWithMissingBootSubScore_IsDiagnosisOnly()
    {
        Assert.Equal(FindingActionability.DiagnosisOnly, Get(Eval(new FindingsInput(StartupItemCount: 30)), "startup.count.high")!.Actionability);
        var f = Get(Eval(new FindingsInput(Health: Health(missing: HealthScoreKind.Boot), StartupItemCount: 30)), "startup.count.high")!;
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
    }

    [Fact]
    public void Startup_CarriesTheCountAndBaselineAsFacts()
    {
        var f = Get(Eval(new FindingsInput(StartupItemCount: 20, StorageClass: HealthScoreStorageClass.Nvme)), "startup.count.high")!;
        Assert.Contains(f.Facts, x => x.Key == "startup.count" && x.Number == 20);
        Assert.Contains(f.Facts, x => x.Key == "startup.baseline" && x.Number == FindingsBaselines.StartupBaselineNvme);
    }

    // ---- installed apps ----
    [Theory]
    [InlineData(150, false)]
    [InlineData(151, true)]
    public void Apps_NotableAboveThreshold_InformationalOnly(int count, bool expected)
    {
        var f = Get(Eval(new FindingsInput(InstalledAppCount: count)), "apps.count.high");
        Assert.Equal(expected, f is not null);
        if (f is null) return;
        Assert.Equal(FindingSeverity.Info, f.Severity);
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
        Assert.Null(f.MetricItCanMove);
    }

    // ---- free space ----
    [Theory]
    [InlineData(15.0, null)]
    [InlineData(40.0, null)]
    [InlineData(14.99, FindingSeverity.Notice)]
    [InlineData(10.0, FindingSeverity.Notice)]
    [InlineData(9.99, FindingSeverity.Warning)]
    [InlineData(0.0, FindingSeverity.Warning)]
    public void FreeSpace_ThresholdsAndSeverity(double percent, FindingSeverity? expected)
    {
        var f = Get(Eval(new FindingsInput(SystemDriveFreePercent: percent)), "storage.freespace.low");
        Assert.Equal(expected, f?.Severity);
        if (f is not null) Assert.Equal(EvidenceBasis.Measured, f.Basis);
    }

    [Theory]
    [InlineData(100, FindingActionability.DiagnosisOnly)]
    [InlineData(70, FindingActionability.Actionable)]
    public void FreeSpace_ActionableOnlyWhenStorageSubScoreIsNotHealthy(int storageScore, FindingActionability expected)
    {
        var f = Get(Eval(new FindingsInput(Health: Health(storage: storageScore), SystemDriveFreePercent: 8)), "storage.freespace.low")!;
        Assert.Equal(expected, f.Actionability);
        Assert.Equal("Storage", f.MetricItCanMove);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(-1.0)]
    [InlineData(100.5)]
    [InlineData(double.PositiveInfinity)]
    public void FreeSpace_InvalidValue_IsMissingNotLow(double bad)
    {
        var fs = Eval(new FindingsInput(SystemDriveFreePercent: bad));
        Assert.Null(Get(fs, "storage.freespace.low"));
        Assert.NotNull(Get(fs, "datagap.storage.space"));
    }

    // ---- memory pressure ----
    [Theory]
    [InlineData(MemoryPressureLevel.Normal, null, null)]
    [InlineData(MemoryPressureLevel.Elevated, "memory.pressure.elevated", FindingSeverity.Notice)]
    [InlineData(MemoryPressureLevel.High, "memory.pressure.high", FindingSeverity.Warning)]
    public void Memory_LevelMapsToIdAndSeverity(MemoryPressureLevel level, string? id, FindingSeverity? sev)
    {
        var fs = Eval(new FindingsInput(Memory: Mem(level)));
        var f = fs.SingleOrDefault(x => x.Kind == FindingKind.MemoryPressure);
        Assert.Equal(id, f?.Id);
        Assert.Equal(sev, f?.Severity);
        if (f is not null) Assert.Equal(EvidenceBasis.Measured, f.Basis);
    }

    [Theory]
    [InlineData(100, FindingActionability.DiagnosisOnly)]
    [InlineData(60, FindingActionability.Actionable)]
    public void Memory_ActionableOnlyWhenSubScoreIsNotHealthy(int memScore, FindingActionability expected)
    {
        var f = Get(Eval(new FindingsInput(Health: Health(mem: memScore), Memory: Mem(MemoryPressureLevel.High))), "memory.pressure.high")!;
        Assert.Equal(expected, f.Actionability);
        Assert.Equal("MemoryPressure", f.MetricItCanMove);
    }

    // ---- boot ----
    [Theory]
    [InlineData(100, null)]
    [InlineData(99, FindingSeverity.Notice)]
    [InlineData(50, FindingSeverity.Notice)]
    [InlineData(49, FindingSeverity.Warning)]
    public void Boot_SlowWhenSubScoreBelowHealthy(int bootScore, FindingSeverity? expected)
    {
        var f = Get(Eval(new FindingsInput(Health: Health(boot: bootScore, bootSeconds: 90))), "boot.slow");
        Assert.Equal(expected, f?.Severity);
        if (f is null) return;
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability); // the symptom has no remedy of its own; startup.count.high carries the lever
        Assert.Contains(f.Facts, x => x.Key == "boot.seconds" && x.Number == 90);
    }

    [Fact]
    public void Boot_MissingSubScoreOrNoHealth_IsADataGapNotAVerdict()
    {
        foreach (var i in new[] { new FindingsInput(), new FindingsInput(Health: Health(missing: HealthScoreKind.Boot)) })
        {
            var fs = Eval(i);
            Assert.Null(Get(fs, "boot.slow"));
            Assert.Equal(FindingKind.DataGap, Get(fs, "datagap.boot")!.Kind);
        }
    }

    // ---- disk latency (non-HDD classes) ----
    [Theory]
    [InlineData(HealthScoreStorageClass.SataSsd, 5.0, false)]
    [InlineData(HealthScoreStorageClass.SataSsd, 5.01, true)]
    [InlineData(HealthScoreStorageClass.Nvme, 2.01, true)]
    [InlineData(null, 500.0, false)]
    public void Latency_OnSsdClassesJudgedAgainstTheClassBand(HealthScoreStorageClass? cls, double ms, bool expected)
    {
        var f = Get(Eval(new FindingsInput(SystemDriveLatencyMs: ms, StorageClass: cls)), "storage.latency.high");
        Assert.Equal(expected, f is not null);
        if (f is null) return;
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
        Assert.Equal(EvidenceBasis.Measured, f.Basis);
    }

    // ---- hardware advice: HDD ----
    [Fact]
    public void Hdd_WithoutLatency_IsQuietAdviceNotAProblem()
    {
        var disk = HardwareEvidence.Assess(new DiskEvidenceInput(true, null, null));
        var f = Get(Eval(new FindingsInput(Disk: disk)), "hardware.hdd.system-drive")!;
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
        Assert.Equal(EvidenceBasis.Estimated, f.Basis);
        Assert.Equal(FindingSeverity.Info, f.Severity);
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
        Assert.Null(f.EstimatedGain);
    }

    [Fact]
    public void Hdd_ClassKnownWithoutDiskFinding_IsAlsoQuietAdvice()
    {
        var f = Get(Eval(new FindingsInput(StorageClass: HealthScoreStorageClass.Hdd)), "hardware.hdd.system-drive")!;
        Assert.Equal(FindingSeverity.Info, f.Severity);
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
    }

    [Fact]
    public void Hdd_WithMeasuredSlowDiskFinding_RaisesSeverityAndCarriesLabelVerbatim()
    {
        var disk = HardwareEvidence.Assess(new DiskEvidenceInput(true, 0.080, 0.002));
        var f = Get(Eval(new FindingsInput(Disk: disk, StorageClass: HealthScoreStorageClass.Hdd)), "hardware.hdd.system-drive")!;
        Assert.Equal(FindingSeverity.Notice, f.Severity);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
        Assert.Equal(EvidenceBasis.Estimated, f.Basis);
        Assert.Contains(EvidenceKeys.DiskReadLatency, f.EvidenceKeys);
    }

    [Theory]
    [InlineData(24.99, FindingSeverity.Info)]
    [InlineData(25.0, FindingSeverity.Notice)]
    public void Hdd_SlowLatencyBoundaryFromTheSystemDriveProbe(double ms, FindingSeverity expected)
        => Assert.Equal(expected, Get(Eval(new FindingsInput(SystemDriveLatencyMs: ms, StorageClass: HealthScoreStorageClass.Hdd)), "hardware.hdd.system-drive")!.Severity);

    [Fact]
    public void Hdd_NoAdviceForAnSsdOrUnknownDrive()
    {
        Assert.Null(Get(Eval(new FindingsInput(StorageClass: HealthScoreStorageClass.Nvme)), "hardware.hdd.system-drive"));
        Assert.Null(Get(Eval(new FindingsInput(Disk: HardwareEvidence.Assess(new DiskEvidenceInput(false, 0.001, 0.001)))), "hardware.hdd.system-drive"));
        Assert.Null(Get(Eval(new FindingsInput()), "hardware.hdd.system-drive"));
    }

    // ---- hardware advice: RAM, thermal, GPU ----
    [Theory]
    [InlineData(HealthScoreRamClass.UpTo4Gb, MemoryPressureLevel.High, true)]
    [InlineData(HealthScoreRamClass.UpTo4Gb, MemoryPressureLevel.Elevated, false)]
    [InlineData(HealthScoreRamClass.UpTo4Gb, MemoryPressureLevel.Normal, false)]
    [InlineData(HealthScoreRamClass.Gb8, MemoryPressureLevel.High, false)]
    [InlineData(HealthScoreRamClass.Gb32Plus, MemoryPressureLevel.High, false)]
    public void LowRam_NeedsLowRamClassAndHighPressure(HealthScoreRamClass ram, MemoryPressureLevel level, bool expected)
    {
        var f = Get(Eval(new FindingsInput(RamClass: ram, Memory: Mem(level))), "hardware.ram.low");
        Assert.Equal(expected, f is not null);
        if (f is null) return;
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
        Assert.Equal(EvidenceBasis.Estimated, f.Basis);
        Assert.Null(f.EstimatedGain);
    }

    [Fact]
    public void LowRam_UnknownRamClassOrMissingPressure_NoAdvice()
    {
        Assert.Null(Get(Eval(new FindingsInput(Memory: Mem(MemoryPressureLevel.High))), "hardware.ram.low"));
        Assert.Null(Get(Eval(new FindingsInput(RamClass: HealthScoreRamClass.UpTo4Gb)), "hardware.ram.low"));
    }

    [Fact]
    public void Thermal_ConfirmedThrottlingBecomesAdviceWithLabelAndEvidenceKeys()
    {
        var cpu = new HardwareFinding(HardwareFindingKind.ThermalThrottling, EvidenceLabel.Confirmed, [EvidenceKeys.CpuDemand, EvidenceKeys.CpuClock, EvidenceKeys.Thermal], []);
        var f = Get(Eval(new FindingsInput(Cpu: cpu)), "hardware.thermal")!;
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
        Assert.Equal(EvidenceBasis.Estimated, f.Basis);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Equal(cpu.Evidence, f.EvidenceKeys);
    }

    [Theory]
    [InlineData(HardwareFindingKind.InsufficientData)]
    [InlineData(HardwareFindingKind.NormalFrequencyScaling)]
    [InlineData(HardwareFindingKind.NoSlowdownObserved)]
    [InlineData(HardwareFindingKind.BatterySaving)]
    [InlineData(HardwareFindingKind.PowerLimitThrottling)]
    [InlineData(HardwareFindingKind.RunningSlowerCauseUnknown)]
    public void Thermal_OtherCpuFindingsAreNotThermalAdvice(HardwareFindingKind kind)
        => Assert.Null(Get(Eval(new FindingsInput(Cpu: new HardwareFinding(kind, EvidenceLabel.Suspected, [], []))), "hardware.thermal"));

    [Theory]
    [InlineData(GpuFindingKind.VramPressure, "hardware.gpu.vram")]
    [InlineData(GpuFindingKind.EngineSaturated, "hardware.gpu.engine")]
    [InlineData(GpuFindingKind.NoPressure, null)]
    [InlineData(GpuFindingKind.InsufficientData, null)]
    public void Gpu_PressureBecomesAdvice(GpuFindingKind kind, string? id)
    {
        var fs = Eval(new FindingsInput(Gpu: new GpuFinding(kind, EvidenceLabel.Confirmed, [EvidenceKeys.GpuVramUsage], [])));
        var f = fs.SingleOrDefault(x => x.Id.StartsWith("hardware.gpu.", StringComparison.Ordinal));
        Assert.Equal(id, f?.Id);
        if (f is not null)
        {
            Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
            Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        }
    }

    // ---- hardware advice: battery and drive wear (status-aware) ----
    [Theory]
    [InlineData(39.9, SourceStatus.Ok, null)]
    [InlineData(40.0, SourceStatus.Ok, FindingSeverity.Notice)]
    [InlineData(59.9, SourceStatus.Ok, FindingSeverity.Notice)]
    [InlineData(60.0, SourceStatus.Ok, FindingSeverity.Warning)]
    [InlineData(90.0, SourceStatus.AccessDenied, null)]
    [InlineData(90.0, SourceStatus.NotAvailable, null)]
    [InlineData(90.0, SourceStatus.ReadError, null)]
    public void Battery_WearIsAdviceOnlyWithReadableStatus(double wear, SourceStatus status, FindingSeverity? expected)
    {
        var f = Get(Eval(new FindingsInput(Battery: new BatteryHealth(50000, 30000, wear, status))), "hardware.battery.wear");
        Assert.Equal(expected, f?.Severity);
        if (f is null) return;
        Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
        Assert.Equal(EvidenceBasis.Estimated, f.Basis);
    }

    [Fact]
    public void Battery_NullWearWithOkStatus_NoFinding()
        => Assert.Null(Get(Eval(new FindingsInput(Battery: new BatteryHealth(null, null, null, SourceStatus.Ok))), "hardware.battery.wear"));

    [Theory]
    [InlineData(79, SourceStatus.Ok, false)]
    [InlineData(80, SourceStatus.Ok, true)]
    [InlineData(95, SourceStatus.AccessDenied, false)]
    [InlineData(95, SourceStatus.NotAvailable, false)]
    public void DriveWear_AdviceOnlyWithReadableReliabilityStatus(int wear, SourceStatus status, bool expected)
    {
        var drives = new[] { new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 512_000_000_000, wear, null, null, status) };
        var f = Get(Eval(new FindingsInput(Drives: drives)), "hardware.drive.wear");
        Assert.Equal(expected, f is not null);
        if (f is not null) Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability);
    }

    [Fact]
    public void DriveWear_NullWear_NoFinding_AndTwoWornDrivesGiveOneFinding()
    {
        var nullWear = new[] { new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 1, null, null, null, SourceStatus.Ok) };
        Assert.Null(Get(Eval(new FindingsInput(Drives: nullWear)), "hardware.drive.wear"));
        var two = new[]
        {
            new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 1, 85, null, null, SourceStatus.Ok),
            new StorageHealth("disk1", StorageMediaType.Ssd, StorageBusType.Sata, 1, 90, null, null, SourceStatus.Ok),
        };
        var f = Get(Eval(new FindingsInput(Drives: two)), "hardware.drive.wear")!;
        Assert.Contains(f.Facts, x => x.Key == "drive.wearPercentUsed" && x.Number == 90); // worst drive
    }

    [Fact]
    public void HardwareAdvice_NeverReadsOrChangesTheScore_AndIsNeverActionable()
    {
        var health = Health(boot: 40, storage: 40, mem: 40);
        var before = health.SubScores.Select(s => s.Score).ToArray();
        var cpu = new HardwareFinding(HardwareFindingKind.ThermalThrottling, EvidenceLabel.Confirmed, [EvidenceKeys.Thermal], []);
        var fs = Eval(new FindingsInput(Health: health, Cpu: cpu, Disk: HardwareEvidence.Assess(new DiskEvidenceInput(true, 0.1, 0.1)),
            StorageClass: HealthScoreStorageClass.Hdd, RamClass: HealthScoreRamClass.UpTo4Gb, Memory: Mem(MemoryPressureLevel.High),
            Battery: new BatteryHealth(1, 1, 70, SourceStatus.Ok)));
        Assert.Equal(before, health.SubScores.Select(s => s.Score).ToArray());
        Assert.Equal(80, health.Overall);
        Assert.All(fs.Where(f => f.Kind == FindingKind.HardwareLimit), f => Assert.Equal(FindingActionability.HardwareAdvice, f.Actionability));
    }

    // ---- managed PC ----
    [Theory]
    [InlineData(ManagedPcState.Unmanaged, false)]
    [InlineData(ManagedPcState.PossiblyManaged, true)]
    [InlineData(ManagedPcState.Managed, true)]
    public void ManagedPc_InformationalFindingUnlessUnmanaged(ManagedPcState state, bool expected)
    {
        var f = Get(Eval(new FindingsInput(Managed: new ManagedPcAssessment(state, ["domain-joined"]))), "managed.pc");
        Assert.Equal(expected, f is not null);
        if (f is null) return;
        Assert.Equal(FindingSeverity.Info, f.Severity);
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
        Assert.True(f.PolicyControlled);
        Assert.Equal(EvidenceBasis.ObservedCount, f.Basis);
    }

    [Theory]
    [InlineData(ManagedPcState.Managed, FindingActionability.DiagnosisOnly, true)]
    [InlineData(ManagedPcState.PossiblyManaged, FindingActionability.DiagnosisOnly, true)]
    [InlineData(ManagedPcState.Unmanaged, FindingActionability.Actionable, false)]
    public void ManagedPc_ManagedDemotesActionableToDiagnosisOnlyWithFlag(ManagedPcState state, FindingActionability expected, bool flagged)
    {
        var fs = Eval(new FindingsInput(Health: Health(boot: 50, storage: 50), StartupItemCount: 30, SystemDriveFreePercent: 5,
            Managed: new ManagedPcAssessment(state, [])));
        foreach (var id in new[] { "startup.count.high", "storage.freespace.low" })
        {
            var f = Get(fs, id)!;
            Assert.Equal(expected, f.Actionability);
            Assert.Equal(flagged, f.PolicyControlled);
        }
    }

    [Fact]
    public void ManagedPc_ReasonsAreNotCopied()
    {
        var f = Get(Eval(new FindingsInput(Managed: new ManagedPcAssessment(ManagedPcState.Managed, ["joined to contoso.example"]))), "managed.pc")!;
        Assert.DoesNotContain(f.Facts, x => x.Text is not null && x.Text.Contains("contoso", StringComparison.OrdinalIgnoreCase));
    }

    // ---- step change + attribution ----
    [Fact]
    public void StepChange_ConfirmedLabelCarriedVerbatim_WithoutTheItemName()
    {
        var f = Get(Eval(new FindingsInput(StepChange: Step(), Attribution: Confirmed())), "timeline.step.change")!;
        Assert.Equal(CauseLabel.Confirmed, f.Cause);
        Assert.Equal(EvidenceBasis.Measured, f.Basis);
        Assert.Equal(FindingSeverity.Notice, f.Severity);
        Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
        Assert.Contains(f.Facts, x => x.Key == "cause.timeCostMs" && x.Number == 4200);
        Assert.Contains(f.Facts, x => x.Key == "step.delta" && x.Number == 15);
        Assert.DoesNotContain(f.Facts, x => x.Text is not null && x.Text.Contains("Fabrikam", StringComparison.Ordinal));
    }

    [Fact]
    public void StepChange_SuspectedAndUnknownLabelsAreNeverUpgraded()
    {
        var s = Get(Eval(new FindingsInput(StepChange: Step(), Attribution: Suspected())), "timeline.step.change")!;
        Assert.Equal(CauseLabel.Suspected, s.Cause);
        Assert.Contains(s.Facts, x => x.Key == "cause.candidateCount" && x.Number == 3);
        Assert.Equal(CauseLabel.Unknown, Get(Eval(new FindingsInput(StepChange: Step(), Attribution: Unknown())), "timeline.step.change")!.Cause);
        Assert.Equal(CauseLabel.Unknown, Get(Eval(new FindingsInput(StepChange: Step())), "timeline.step.change")!.Cause);
    }

    [Theory]
    [InlineData(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, null, null)]   // confirmed without an item
    [InlineData(CauseLabel.Suspected, AttributionReason.RecordedEventsBeforeChange, null, null)]  // suspected without candidates
    [InlineData(CauseLabel.Confirmed, AttributionReason.NoRecordedEvent, "Item", 10.0)]          // label and reason disagree
    public void StepChange_InconsistentAttributionDegradesToUnknown(CauseLabel label, AttributionReason reason, string? item, double? cost)
    {
        var bad = new AttributionResult(label, reason, item, cost, [], 0);
        Assert.False(bad.IsConsistent);
        Assert.Equal(CauseLabel.Unknown, Get(Eval(new FindingsInput(StepChange: Step(), Attribution: bad)), "timeline.step.change")!.Cause);
    }

    [Fact]
    public void StepChange_ImprovementIsInfo_DegradationIsNotice()
    {
        Assert.Equal(FindingSeverity.Info, Get(Eval(new FindingsInput(StepChange: Step(StepDirection.Improvement))), "timeline.step.change")!.Severity);
        Assert.Equal(FindingSeverity.Notice, Get(Eval(new FindingsInput(StepChange: Step())), "timeline.step.change")!.Severity);
    }

    // ---- data gaps ----
    [Fact]
    public void AllUnavailable_ProducesOnlyDataGaps()
    {
        var fs = Eval(new FindingsInput());
        Assert.NotEmpty(fs);
        Assert.All(fs, f =>
        {
            Assert.Equal(FindingKind.DataGap, f.Kind);
            Assert.Equal(FindingActionability.DiagnosisOnly, f.Actionability);
            Assert.Null(f.MetricItCanMove);
            Assert.Equal(FindingSeverity.Info, f.Severity);
            Assert.Contains(f.Facts, x => x.Key == "gap.source" && x.Text is not null);
        });
        Assert.Equal(["datagap.boot", "datagap.memory.pressure", "datagap.startup.count", "datagap.storage.space"], fs.Select(f => f.Id).ToArray());
    }

    [Fact]
    public void UnavailableHardwareStatuses_NeverProduceAGapOrAFinding()
    {
        // battery/drive/GPU/CPU absence does not change any verdict: no gap, and certainly no "healthy" claim.
        var full = new FindingsInput(Health: Health(), StartupItemCount: 1, SystemDriveFreePercent: 50, Memory: Mem(MemoryPressureLevel.Normal),
            Battery: new BatteryHealth(null, null, null, SourceStatus.AccessDenied),
            Drives: [new StorageHealth("disk0", StorageMediaType.Unknown, StorageBusType.Unknown, 0, null, null, null, SourceStatus.AccessDenied)],
            Cpu: new HardwareFinding(HardwareFindingKind.InsufficientData, EvidenceLabel.Unknown, [], [EvidenceKeys.CpuDemand]),
            Gpu: new GpuFinding(GpuFindingKind.InsufficientData, EvidenceLabel.Unknown, [], []));
        Assert.Empty(Eval(full));
    }

    [Fact]
    public void GapsAppearOnlyForTheMissingSource()
    {
        var fs = Eval(new FindingsInput(Health: Health(), StartupItemCount: 1, Memory: Mem(MemoryPressureLevel.Normal)));
        Assert.Equal(["datagap.storage.space"], fs.Select(f => f.Id).ToArray());
    }

    // ---- healthy-PC rule ----
    public static IEnumerable<object[]> HealthyGrid()
    {
        foreach (var storage in new HealthScoreStorageClass?[] { null, HealthScoreStorageClass.Hdd, HealthScoreStorageClass.SataSsd, HealthScoreStorageClass.Nvme })
        foreach (var ram in new HealthScoreRamClass?[] { null, HealthScoreRamClass.UpTo4Gb, HealthScoreRamClass.Gb8, HealthScoreRamClass.Gb32Plus })
        foreach (var startup in new int?[] { null, 0, 12, 60 })           // even a big startup list is no remedy when boot already scores 100
        foreach (var free in new double?[] { null, 15, 55 })
        foreach (var mem in new[] { MemoryPressureLevel.Normal, MemoryPressureLevel.Elevated, MemoryPressureLevel.High })
        foreach (var managed in new ManagedPcState?[] { null, ManagedPcState.Unmanaged, ManagedPcState.Managed })
            yield return [storage!, ram!, startup!, free!, mem, managed!];
    }

    [Theory]
    [MemberData(nameof(HealthyGrid))]
    public void HealthyPc_YieldsNoActionableFinding(HealthScoreStorageClass? storage, HealthScoreRamClass? ram, int? startup, double? free, MemoryPressureLevel mem, ManagedPcState? managed)
    {
        // every sub-score is healthy (100): whatever the counts, hardware facts and levels say, nothing may be Actionable.
        var input = new FindingsInput(
            Health: Health(), StartupItemCount: startup, InstalledAppCount: 400, SystemDriveFreePercent: free, SystemDriveLatencyMs: 1,
            Memory: Mem(mem), StorageClass: storage, RamClass: ram,
            Disk: HardwareEvidence.Assess(new DiskEvidenceInput(storage == HealthScoreStorageClass.Hdd, null, null)),
            Managed: managed is { } m ? new ManagedPcAssessment(m, []) : null,
            StepChange: Step(), Attribution: Suspected());
        var fs = Eval(input);
        Assert.DoesNotContain(fs, f => f.Actionability == FindingActionability.Actionable);
        Assert.Empty(FindingsSuppression.ActionableList(fs));
    }

    [Fact]
    public void HealthyPc_StillGetsAnAccurateDiagnosis()
    {
        // healthy: no problems claimed, only plain facts (apps count is informational).
        var fs = Eval(new FindingsInput(Health: Health(), StartupItemCount: 5, SystemDriveFreePercent: 60, Memory: Mem(MemoryPressureLevel.Normal), InstalledAppCount: 40));
        Assert.Empty(fs);
    }

    [Fact]
    public void ActionableInvariant_HoldsOverAGridOfUnhealthyInputs()
    {
        var count = 0;
        foreach (var boot in new[] { 100, 80, 20 })
        foreach (var storage in new[] { 100, 60 })
        foreach (var mem in new[] { 100, 40 })
        foreach (var missing in new HealthScoreKind?[] { null, HealthScoreKind.Boot, HealthScoreKind.Storage, HealthScoreKind.MemoryPressure })
        foreach (var level in new[] { MemoryPressureLevel.Normal, MemoryPressureLevel.High })
        foreach (var free in new double?[] { null, 5, 30 })
        foreach (var managed in new[] { ManagedPcState.Unmanaged, ManagedPcState.Managed })
        {
            var health = Health(boot: boot, storage: storage, mem: mem, missing: missing);
            var fs = Eval(new FindingsInput(Health: health, StartupItemCount: 40, SystemDriveFreePercent: free, Memory: Mem(level),
                StorageClass: HealthScoreStorageClass.Hdd, Managed: new ManagedPcAssessment(managed, [])));
            foreach (var f in fs.Where(f => f.Actionability == FindingActionability.Actionable))
            {
                count++;
                Assert.NotNull(f.MetricItCanMove);
                var kind = Enum.Parse<HealthScoreKind>(f.MetricItCanMove!);
                Assert.True(health.SubScores.Single(s => s.Kind == kind).Score is < 100, $"{f.Id} is actionable on a healthy or missing sub-score");
                Assert.False(f.PolicyControlled);
                Assert.Equal(ManagedPcState.Unmanaged, managed);
            }
        }
        Assert.True(count > 0, "the grid must exercise at least one actionable finding");
    }

    // ---- ordering, determinism, mutation ----
    private static FindingsInput Busy() => new(
        Health: Health(boot: 40, storage: 50, mem: 50, bootSeconds: 120), StartupItemCount: 40, InstalledAppCount: 300, SystemDriveFreePercent: 6, SystemDriveLatencyMs: 40,
        Memory: Mem(MemoryPressureLevel.High), StorageClass: HealthScoreStorageClass.Hdd, RamClass: HealthScoreRamClass.UpTo4Gb,
        Disk: HardwareEvidence.Assess(new DiskEvidenceInput(true, 0.06, 0.06)),
        Cpu: new HardwareFinding(HardwareFindingKind.ThermalThrottling, EvidenceLabel.Confirmed, [EvidenceKeys.Thermal], []),
        Battery: new BatteryHealth(1, 1, 65, SourceStatus.Ok), Managed: new ManagedPcAssessment(ManagedPcState.Unmanaged, []),
        StepChange: Step(), Attribution: Suspected());

    [Fact]
    public void Findings_AreOrderedBySeverityDescendingThenId()
    {
        var fs = Eval(Busy());
        Assert.True(fs.Count > 8);
        for (var i = 1; i < fs.Count; i++)
        {
            var (a, b) = (fs[i - 1], fs[i]);
            Assert.True(a.Severity > b.Severity || (a.Severity == b.Severity && string.CompareOrdinal(a.Id, b.Id) < 0), $"{a.Id} before {b.Id}");
        }
        Assert.Equal(fs.Count, fs.Select(f => f.Id).Distinct().Count());
    }

    [Fact]
    public void Evaluate_IsDeterministic()
    {
        string Dump(IReadOnlyList<Finding> fs) => string.Join("|", fs.Select(f =>
            $"{f.Id}/{f.Severity}/{f.Basis}/{f.Actionability}/{f.MetricItCanMove}/{f.Label}/{f.Cause}/{f.Suppressed}/{string.Join(",", f.EvidenceKeys)}/" +
            string.Join(",", f.Facts.Select(x => $"{x.Key}={x.Number}{x.Text}{x.Unit}"))));
        Assert.Equal(Dump(Eval(Busy())), Dump(Eval(Busy())));
    }

    [Fact]
    public void Evaluate_DoesNotMutateItsInputs()
    {
        var drives = new List<StorageHealth> { new("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 1, 85, null, null, SourceStatus.Ok) };
        var suppress = new List<string> { "boot.slow", "gone.forever" };
        var health = Health(boot: 40);
        var input = Busy() with { Drives = drives, Suppressions = suppress, Health = health };
        var healthScores = health.SubScores.ToArray();
        Eval(input);
        Assert.Single(drives);
        Assert.Equal(["boot.slow", "gone.forever"], suppress);
        Assert.Equal(healthScores, health.SubScores.ToArray());
    }

    [Fact]
    public void EstimatedGain_IsNullEverywhereInV0_NoEvidenceBasedEstimatorExistsYet()
        => Assert.All(Eval(Busy()), f => Assert.Null(f.EstimatedGain));

    [Fact]
    public void Evaluate_NullInputThrows() => Assert.Throws<ArgumentNullException>(() => FindingsEngine.Evaluate(null!));

    // ---- privacy: no names ----
    [Fact]
    public void NoStartupAppOrCauseNamesLeakIntoAnyFinding()
    {
        var startup = new[]
        {
            new StartupItem(StartupItem.MakeId(StartupSource.RunKeyUser, "ContosoSyncAgent"), StartupSource.RunKeyUser, "ContosoSyncAgent", @"C:\Users\fakeuser\AppData\contoso.exe", true, "Contoso Ltd"),
            new StartupItem(StartupItem.MakeId(StartupSource.RunKeyMachine, "FabrikamTray"), StartupSource.RunKeyMachine, "FabrikamTray", null, true, "Fabrikam Inc"),
        };
        var apps = new[] { new InstalledApp("a1", "Northwind Studio", "Northwind", "1.0", null, true) };
        var input = Busy() with
        {
            StartupItemCount = 40 + startup.Length, InstalledAppCount = 300 + apps.Length,
            Attribution = new AttributionResult(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, "FabrikamTray", 3000, [], 0),
        };
        var secrets = new[] { "ContosoSyncAgent", "FabrikamTray", "Contoso", "Fabrikam", "Northwind", "fakeuser", "hklm-run", "hkcu-run" };
        var all = Eval(input).SelectMany(f => new[] { f.Id }.Concat(f.EvidenceKeys)
            .Concat(f.Facts.SelectMany(x => new[] { x.Key, x.Text ?? "", x.Unit ?? "" })));
        foreach (var s in all)
            foreach (var secret in secrets)
                Assert.DoesNotContain(secret, s, StringComparison.OrdinalIgnoreCase);
    }

    // ---- suppression ("Keep as is") ----
    [Fact]
    public void Suppression_MarksFindingsByIdAndKeepsThemComputed()
    {
        var fs = Eval(Busy() with { Suppressions = ["startup.count.high", "hardware.thermal", "removed.long.ago"] });
        Assert.True(Get(fs, "startup.count.high")!.Suppressed);
        Assert.True(Get(fs, "hardware.thermal")!.Suppressed);
        Assert.False(Get(fs, "boot.slow")!.Suppressed);
        Assert.Null(Get(fs, "removed.long.ago"));
        Assert.DoesNotContain(FindingsSuppression.ActionableList(fs), f => f.Id == "startup.count.high");
    }

    [Fact]
    public void Suppression_ActionableListKeepsOnlyUnsuppressedActionable()
    {
        var fs = Eval(Busy());
        var actionable = fs.Where(f => f.Actionability == FindingActionability.Actionable).Select(f => f.Id).ToArray();
        Assert.Contains("startup.count.high", actionable);
        var after = FindingsSuppression.ActionableList(Eval(Busy() with { Suppressions = ["startup.count.high"] }));
        Assert.Equal(actionable.Where(i => i != "startup.count.high"), after.Select(f => f.Id));
    }

    [Fact]
    public void Suppression_StaysOnWhenTheFindingGetsWorse()
    {
        var mild = Eval(new FindingsInput(StartupItemCount: 10, StorageClass: HealthScoreStorageClass.Hdd, Suppressions: ["startup.count.high"]));
        var worse = Eval(new FindingsInput(StartupItemCount: 60, StorageClass: HealthScoreStorageClass.Hdd, Suppressions: ["startup.count.high"]));
        Assert.True(Get(mild, "startup.count.high")!.Suppressed);
        Assert.True(Get(worse, "startup.count.high")!.Suppressed);
        Assert.NotEqual(Get(mild, "startup.count.high")!.Severity, Get(worse, "startup.count.high")!.Severity);
    }

    [Fact]
    public void FindingsSuppression_Apply_IgnoresUnknownIds_NeverClearsAndDoesNotMutate()
    {
        var f1 = Eval(Busy());
        var snapshot = f1.ToArray();
        var applied = FindingsSuppression.Apply(f1, ["boot.slow", "nope"]);
        Assert.Equal(f1.Count, applied.Count);
        Assert.Equal(f1.Select(f => f.Id), applied.Select(f => f.Id));
        Assert.Equal(["boot.slow"], applied.Where(f => f.Suppressed).Select(f => f.Id).ToArray());
        Assert.Equal(snapshot, f1.ToArray());
        var again = FindingsSuppression.Apply(applied, []);
        Assert.True(Get(again, "boot.slow")!.Suppressed); // an empty set never un-suppresses
        Assert.Equal(applied.Select(f => f.Id), FindingsSuppression.Apply(applied, null).Select(f => f.Id));
    }

    [Fact]
    public void FindingsSuppression_NullFindingsThrow()
    {
        Assert.Throws<ArgumentNullException>(() => FindingsSuppression.Apply(null!, []));
        Assert.Throws<ArgumentNullException>(() => FindingsSuppression.ActionableList(null!));
    }
}
