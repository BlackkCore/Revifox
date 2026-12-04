using System.Reflection;

namespace Revifox.Core;

public class HealthScoreTests
{
    private static readonly string[] Keys = ["responsiveness", "boot", "memory", "free", "latency", "background"];

    public static TheoryData<HealthScoreStorageClass, HealthScoreRamClass, string> ClassByKey()
    {
        var d = new TheoryData<HealthScoreStorageClass, HealthScoreRamClass, string>();
        foreach (var s in Enum.GetValues<HealthScoreStorageClass>())
            foreach (var r in Enum.GetValues<HealthScoreRamClass>())
                foreach (var k in Keys) d.Add(s, r, k);
        return d;
    }

    public static TheoryData<HealthScoreStorageClass, HealthScoreRamClass> Classes()
    {
        var d = new TheoryData<HealthScoreStorageClass, HealthScoreRamClass>();
        foreach (var s in Enum.GetValues<HealthScoreStorageClass>())
            foreach (var r in Enum.GetValues<HealthScoreRamClass>()) d.Add(s, r);
        return d;
    }

    private static HealthBand BandOf(HealthScoreBands b, string key) => key switch
    {
        "responsiveness" => b.ResponsivenessMs,
        "boot" => b.BootSeconds,
        "memory" => b.MemoryCommitRatio,
        "free" => b.FreeSpacePercent,
        "latency" => b.DiskLatencyMs,
        "background" => b.BackgroundCpuPercent,
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    private static HealthScoreKind KindOf(string key) => key switch
    {
        "responsiveness" => HealthScoreKind.Responsiveness,
        "boot" => HealthScoreKind.Boot,
        "memory" => HealthScoreKind.MemoryPressure,
        "free" or "latency" or "storage" => HealthScoreKind.Storage,
        "stability" => HealthScoreKind.Stability,
        "background" => HealthScoreKind.BackgroundLoad,
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    private static HealthScoreMetric M(double value, int samples = 5, double spread = 0, double? previous = null) => new(value, samples, spread, previous);

    private static HealthScoreInput Healthy(HealthScoreStorageClass s = HealthScoreStorageClass.Nvme, HealthScoreRamClass r = HealthScoreRamClass.Gb16)
    {
        var b = HealthScoreBands.For(s, r);
        return new HealthScoreInput(s, r,
            M(b.ResponsivenessMs.Healthy), M(b.BootSeconds.Healthy), M(b.MemoryCommitRatio.Healthy),
            M(b.FreeSpacePercent.Healthy), M(b.DiskLatencyMs.Healthy), new HealthScoreStabilityInput(0, 0, 0, 30), M(b.BackgroundCpuPercent.Healthy));
    }

    private static HealthScoreInput With(HealthScoreInput i, string key, HealthScoreMetric? m) => key switch
    {
        "responsiveness" => i with { ResponsivenessMs = m },
        "boot" => i with { BootSeconds = m },
        "memory" => i with { MemoryCommitRatio = m },
        "free" => i with { SystemDriveFreePercent = m },
        "latency" => i with { DiskLatencyMs = m },
        "background" => i with { BackgroundCpuPercent = m },
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    private static HealthSubScore Sub(HealthScoreResult r, string key) => r.SubScores.Single(s => s.Kind == KindOf(key));

    private static int? ScoreOf(HealthScoreInput i, string key) => Sub(HealthScoreCalculator.Compute(i), key).Score;

    // ---- bands: inside = 100, poor edge = 0, linear in between ----

    [Theory, MemberData(nameof(ClassByKey))]
    public void InsideHealthyBand_Scores100(HealthScoreStorageClass s, HealthScoreRamClass r, string key)
    {
        var band = BandOf(HealthScoreBands.For(s, r), key);
        var inside = key == "free" ? band.Healthy * 2 : band.Healthy * 0.5;
        Assert.Equal(100, ScoreOf(With(Healthy(s, r), key, M(band.Healthy)), key));
        Assert.Equal(100, ScoreOf(With(Healthy(s, r), key, M(inside)), key));
    }

    [Theory, MemberData(nameof(ClassByKey))]
    public void AtAndBeyondPoorEdge_Scores0(HealthScoreStorageClass s, HealthScoreRamClass r, string key)
    {
        var band = BandOf(HealthScoreBands.For(s, r), key);
        var beyond = band.Poor + (band.Poor - band.Healthy);
        if (key == "free") beyond = 0;
        Assert.Equal(0, ScoreOf(With(Healthy(s, r), key, M(band.Poor)), key));
        Assert.Equal(0, ScoreOf(With(Healthy(s, r), key, M(beyond)), key));
    }

    [Theory, MemberData(nameof(ClassByKey))]
    public void BetweenEdges_FallsLinearly(HealthScoreStorageClass s, HealthScoreRamClass r, string key)
    {
        var band = BandOf(HealthScoreBands.For(s, r), key);
        double At(double fraction) => band.Healthy + (band.Poor - band.Healthy) * fraction;
        Assert.Equal(75, ScoreOf(With(Healthy(s, r), key, M(At(0.25))), key));
        Assert.Equal(50, ScoreOf(With(Healthy(s, r), key, M(At(0.5))), key));
        Assert.Equal(25, ScoreOf(With(Healthy(s, r), key, M(At(0.75))), key));
    }

    [Theory]
    [InlineData(0, 0, 0, 100)]
    [InlineData(3, 0, 0, 100)]   // 3 penalty points = healthy edge
    [InlineData(0, 0, 1, 95)]    // 4
    [InlineData(0, 1, 0, 76)]    // 8
    [InlineData(13, 0, 0, 52)]   // 13
    [InlineData(0, 0, 6, 0)]     // 24 = poor edge
    [InlineData(0, 3, 0, 0)]     // 24
    [InlineData(100, 5, 5, 0)]
    public void Stability_PenaltyFromCounts(int crashes, int bsod, int shutdowns, int expected)
    {
        var i = Healthy() with { Stability = new HealthScoreStabilityInput(crashes, bsod, shutdowns, 30) };
        Assert.Equal(expected, ScoreOf(i, "stability"));
    }

    [Fact]
    public void Stability_BlueScreensAndShutdownsWeighMoreThanCrashes()
    {
        Assert.True(HealthScoreModel.BlueScreenPenalty > HealthScoreModel.UnexpectedShutdownPenalty);
        Assert.True(HealthScoreModel.UnexpectedShutdownPenalty > HealthScoreModel.AppCrashPenalty);
        var sub = HealthScoreCalculator.Compute(Healthy() with { Stability = new HealthScoreStabilityInput(0, 1, 0, 30) }).SubScores.Single(x => x.Kind == HealthScoreKind.Stability);
        Assert.Equal(HealthScoreModel.BlueScreenPenalty, sub.MetricValue);
    }

    // ---- storage: free space combined with latency ----

    [Theory]
    [InlineData(40, 100)]
    [InlineData(15, 100)]   // healthy at 15%
    [InlineData(12.5, 50)]  // caution 10-15 falls linearly from 100 to 0 at the 10% poor edge (spec section 22)
    [InlineData(10, 0)]     // the poor edge scores 0
    [InlineData(9.9, 0)]    // below the edge stays 0
    [InlineData(5, 0)]
    [InlineData(0, 0)]
    public void Storage_FreeSpaceBands(double freePercent, int expected)
        => Assert.Equal(expected, ScoreOf(Healthy() with { SystemDriveFreePercent = M(freePercent) }, "storage"));

    [Fact]
    public void FreeSpacePoorEdge_MatchesTheFindingsWarningThreshold() =>
        Assert.Equal(FindingsBaselines.FreeSpaceWarningPercent, HealthScoreBands.FreeSpacePoorPercent);

    [Fact]
    public void Storage_IsTheWorseOfFreeSpaceAndLatency_AndReportsTheLimitingMetric()
    {
        var b = HealthScoreBands.For(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16);
        var slowDisk = HealthScoreCalculator.Compute(Healthy() with { DiskLatencyMs = M(b.DiskLatencyMs.Poor) }).SubScores.Single(x => x.Kind == HealthScoreKind.Storage);
        Assert.Equal(0, slowDisk.Score);
        Assert.Equal(b.DiskLatencyMs.Poor, slowDisk.MetricValue);
        Assert.Equal(b.DiskLatencyMs.Healthy, slowDisk.BandHealthy);

        var fullDisk = HealthScoreCalculator.Compute(Healthy() with { SystemDriveFreePercent = M(13.5), DiskLatencyMs = M((b.DiskLatencyMs.Healthy + b.DiskLatencyMs.Poor) / 2) })
            .SubScores.Single(x => x.Kind == HealthScoreKind.Storage);
        Assert.Equal(50, fullDisk.Score);   // latency (50) is worse than free space (70)
        Assert.Equal(b.DiskLatencyMs.Poor, fullDisk.BandPoor);
    }

    [Fact]
    public void Storage_WorksWithOnlyOneOfItsTwoInputs()
    {
        var freeOnly = Healthy() with { DiskLatencyMs = null, SystemDriveFreePercent = M(12.5) };
        var latencyOnly = Healthy() with { SystemDriveFreePercent = null, DiskLatencyMs = M(HealthScoreBands.Nvme.LatencyPoor) };
        Assert.Equal(50, ScoreOf(freeOnly, "storage"));
        Assert.Equal(0, ScoreOf(latencyOnly, "storage"));
        Assert.Null(ScoreOf(Healthy() with { SystemDriveFreePercent = null, DiskLatencyMs = null }, "storage"));
    }

    // ---- hardware classes ----

    [Fact]
    public void SameBootTime_IsHealthyOnHdd_AndPoorOnNvme()
    {
        int? Boot40(HealthScoreStorageClass s) => ScoreOf(With(Healthy(s), "boot", M(40)), "boot");
        Assert.Equal(100, Boot40(HealthScoreStorageClass.Hdd));
        Assert.True(Boot40(HealthScoreStorageClass.Nvme) < 50);
        Assert.True(Boot40(HealthScoreStorageClass.Hdd) >= Boot40(HealthScoreStorageClass.SataSsd));
        Assert.True(Boot40(HealthScoreStorageClass.SataSsd) > Boot40(HealthScoreStorageClass.Nvme));
    }

    [Fact]
    public void FasterStorage_HasStricterBands()
    {
        var hdd = HealthScoreBands.For(HealthScoreStorageClass.Hdd, HealthScoreRamClass.Gb16);
        var sata = HealthScoreBands.For(HealthScoreStorageClass.SataSsd, HealthScoreRamClass.Gb16);
        var nvme = HealthScoreBands.For(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16);
        foreach (var pick in new Func<HealthScoreBands, HealthBand>[] { b => b.BootSeconds, b => b.ResponsivenessMs, b => b.DiskLatencyMs })
        {
            Assert.True(pick(hdd).Healthy > pick(sata).Healthy && pick(sata).Healthy > pick(nvme).Healthy);
            Assert.True(pick(hdd).Poor > pick(sata).Poor && pick(sata).Poor > pick(nvme).Poor);
        }
    }

    [Fact]
    public void SmallerRam_ScoresTheSameCommitRatioLower()
    {
        int? At(HealthScoreRamClass r) => ScoreOf(With(Healthy(r: r), "memory", M(0.84)), "memory");
        Assert.True(At(HealthScoreRamClass.UpTo4Gb) < At(HealthScoreRamClass.Gb8));
        Assert.True(At(HealthScoreRamClass.Gb8) < At(HealthScoreRamClass.Gb16));
        Assert.True(At(HealthScoreRamClass.Gb16) < At(HealthScoreRamClass.Gb32Plus));
        Assert.Equal(100, At(HealthScoreRamClass.Gb32Plus));
    }

    [Theory]
    [InlineData(3.9, HealthScoreRamClass.UpTo4Gb)]
    [InlineData(4, HealthScoreRamClass.UpTo4Gb)]
    [InlineData(5.99, HealthScoreRamClass.UpTo4Gb)]
    [InlineData(6, HealthScoreRamClass.Gb8)]
    [InlineData(7.8, HealthScoreRamClass.Gb8)]
    [InlineData(11.9, HealthScoreRamClass.Gb8)]
    [InlineData(12, HealthScoreRamClass.Gb16)]
    [InlineData(15.8, HealthScoreRamClass.Gb16)]
    [InlineData(23.9, HealthScoreRamClass.Gb16)]
    [InlineData(24, HealthScoreRamClass.Gb32Plus)]
    [InlineData(64, HealthScoreRamClass.Gb32Plus)]
    public void RamClassEdges(double gb, HealthScoreRamClass expected) => Assert.Equal(expected, HealthScoreHardware.RamClassFromGigabytes(gb));

    [Theory]
    [InlineData(0)]
    [InlineData(-4)]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    public void RamClassRejectsNonsense(double gb) => Assert.Throws<ArgumentOutOfRangeException>(() => HealthScoreHardware.RamClassFromGigabytes(gb));

    // ---- dead band ----

    [Theory]
    [InlineData(30, 28, 3, 85, true)]     // moved 2, variation 3: keep the score at 28 (85), not the new 75
    [InlineData(30, 28, 2, 85, true)]     // exactly at the variation: still kept
    [InlineData(30, 28, 1.9, 75, false)]  // beyond the variation: the new score
    [InlineData(30, 33, 3, 60, true)]     // works in the worsening direction too
    public void DeadBand_KeepsPreviousScoreWithinVariation(double value, double previous, double spread, int expected, bool held)
    {
        var sub = HealthScoreCalculator.Compute(With(Healthy(), "boot", M(value, 5, spread, previous))).SubScores.Single(x => x.Kind == HealthScoreKind.Boot);
        Assert.Equal(held, sub.HeldByDeadBand);
        Assert.Equal(expected, sub.Score);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(double.NaN)]
    [InlineData(-5.0)]
    public void DeadBand_NoUsablePrevious_UsesTheNewValue(double? previous)
    {
        var sub = HealthScoreCalculator.Compute(With(Healthy(), "boot", M(30, 5, 100, previous))).SubScores.Single(x => x.Kind == HealthScoreKind.Boot);
        Assert.False(sub.HeldByDeadBand);
        Assert.Equal(75, sub.Score);
    }

    [Fact]
    public void DeadBand_AppliesToEachStorageComponent()
    {
        // free space moved 13.5 -> 13.0 with variation 1: kept at the 13.5 score (70); latency healthy
        var i = Healthy() with { SystemDriveFreePercent = M(13.0, 5, 1, 13.5) };
        var sub = HealthScoreCalculator.Compute(i).SubScores.Single(x => x.Kind == HealthScoreKind.Storage);
        Assert.True(sub.HeldByDeadBand);
        Assert.Equal(70, sub.Score);
    }

    [Theory]
    [InlineData(30, 5, 3, 29.0, 29.0)]    // moved 1 <= spread 3: held at the previous basis
    [InlineData(30, 5, 3, 25.0, 30.0)]    // moved 5 > spread 3: the new value
    [InlineData(30, 5, 3, null, 30.0)]  // no previous
    [InlineData(24, 5, 3, 26.0, 24.0)]    // inside the NVMe healthy band (<= 25): always the current value
    [InlineData(30, 5, 3, 30.0, 30.0)]    // nothing moved
    public void BasisOf_IsWhatTheDeadBandPublishes(double value, int samples, double spread, double? previous, double expected) =>
        Assert.Equal(expected, HealthScoreCalculator.BasisOf(new HealthScoreMetric(value, samples, spread, previous), HealthScoreBands.ForStorage(HealthScoreStorageClass.Nvme).Boot));

    [Fact]
    public void BasisOf_IgnoredMetric_IsNull()
    {
        var band = HealthScoreBands.ForStorage(HealthScoreStorageClass.Nvme).Boot;
        Assert.Null(HealthScoreCalculator.BasisOf(null, band));
        Assert.Null(HealthScoreCalculator.BasisOf(new HealthScoreMetric(30, 5), null));
        Assert.Null(HealthScoreCalculator.BasisOf(new HealthScoreMetric(double.NaN, 5), band));
        Assert.Null(HealthScoreCalculator.BasisOf(new HealthScoreMetric(30, 0), band));
    }

    // ---- dead band precedence and held-value semantics ----

    private static HealthSubScore BootSub(HealthScoreMetric m) => HealthScoreCalculator.Compute(With(Healthy(), "boot", m)).SubScores.Single(x => x.Kind == HealthScoreKind.Boot);

    [Fact]
    public void DeadBand_CurrentInsideHealthyBand_Scores100_EvenIfPreviousWasOutside()
    {
        // NVMe boot healthy <= 25 s: previous 26 s (95), now 24 s, spread 3. The move is within the spread but 24 s is healthy.
        var sub = BootSub(M(24, 5, 3, 26));
        Assert.Equal(100, sub.Score);
        Assert.False(sub.HeldByDeadBand);
        Assert.Equal(24, sub.MetricValue);
        Assert.Equal(24, sub.ObservedValue);
        Assert.Equal(100, BootSub(M(25, 5, 3, 26)).Score);   // exactly on the healthy edge is inside
    }

    [Fact]
    public void DeadBand_PreviousHealthy_CurrentJustOutsideWithinSpread_HeldAt100()
    {
        var sub = BootSub(M(26, 5, 3, 24));
        Assert.Equal(100, sub.Score);
        Assert.True(sub.HeldByDeadBand);
        Assert.Equal(24, sub.MetricValue);   // the value the score is based on
        Assert.Equal(26, sub.ObservedValue);
    }

    [Fact]
    public void HeldSubScore_MetricValueIsThePreviousValue_ObservedValueIsTheCurrent()
    {
        var held = BootSub(M(30, 5, 3, 28));
        Assert.True(held.HeldByDeadBand);
        Assert.Equal(85, held.Score);
        Assert.Equal(28, held.MetricValue);
        Assert.Equal(30, held.ObservedValue);

        var moved = BootSub(M(30, 5, 1.9, 28));
        Assert.False(moved.HeldByDeadBand);
        Assert.Equal(30, moved.MetricValue);
        Assert.Equal(30, moved.ObservedValue);
    }

    [Fact]
    public void FeedingMetricValueBackAsPrevious_AnchorsTheScoreUntilTheDriftExceedsTheSpread()
    {
        // spread 2: 31.5 is held at the 30 basis; 33 is 3 away from 30 so it scores and becomes the basis; 34.5 is within 2 of 33 and is held there.
        var previous = 30.0;
        var seen = new List<(int? Score, double? Basis)>();
        foreach (var observed in new[] { 31.5, 33.0, 34.5 })
        {
            var sub = BootSub(M(observed, 5, 2, previous));
            seen.Add((sub.Score, sub.MetricValue));
            previous = sub.MetricValue!.Value;
        }
        Assert.Equal([(75, 30.0), (60, 33.0), (60, 33.0)], seen);
    }

    [Theory]
    [InlineData(30, 30, 0)]   // nothing moved
    [InlineData(30, 30, 5)]   // nothing moved, spread irrelevant
    [InlineData(30, 31, 0)]   // moved but no variation to hide it in
    public void NotHeld_WhenNothingMovedOrThereIsNoSpread(double value, double previous, double spread)
    {
        var sub = BootSub(M(value, 5, spread, previous));
        Assert.False(sub.HeldByDeadBand);
        Assert.Equal(value, sub.MetricValue);
        Assert.Equal(value, sub.ObservedValue);
    }

    [Fact]
    public void Storage_HeldOnlyWhenTheLimitingComponentWasHeld()
    {
        var b = HealthScoreBands.For(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16);
        HealthSubScore Storage(HealthScoreInput i) => HealthScoreCalculator.Compute(i).SubScores.Single(x => x.Kind == HealthScoreKind.Storage);

        // free space held (13.5 -> 13.0, variation 1, score 70) but latency at the poor edge (score 0) limits and was not held
        var latencyLimits = Storage(Healthy() with { SystemDriveFreePercent = M(13.0, 5, 1, 13.5), DiskLatencyMs = M(b.DiskLatencyMs.Poor) });
        Assert.Equal(0, latencyLimits.Score);
        Assert.False(latencyLimits.HeldByDeadBand);
        Assert.Equal(b.DiskLatencyMs.Poor, latencyLimits.MetricValue);

        // latency held (10 -> 9 ms, variation 2, score 38) with a better score than free space (11% = 20 is worse),  which was not held: free space limits (11% = 20)
        var freeLimits = Storage(Healthy() with { SystemDriveFreePercent = M(11), DiskLatencyMs = M(9, 5, 2, 10) });
        Assert.Equal(20, freeLimits.Score);
        Assert.False(freeLimits.HeldByDeadBand);
        Assert.Equal(11, freeLimits.MetricValue);

        // limiting component held: held value is the MetricValue, the current one the ObservedValue
        var freeHeld = Storage(Healthy() with { SystemDriveFreePercent = M(13.0, 5, 1, 13.5) });
        Assert.True(freeHeld.HeldByDeadBand);
        Assert.Equal(13.5, freeHeld.MetricValue);
        Assert.Equal(13.0, freeHeld.ObservedValue);
    }

    // ---- unknown hardware class ----

    [Fact]
    public void UnknownStorageClass_BootResponsivenessAndLatencyAreMissing_FreeSpaceStillScores()
    {
        // every metric present, including terrible latency/boot/responsiveness that must NOT be scored against a guessed band
        var r = HealthScoreCalculator.Compute(Healthy() with { Storage = null, DiskLatencyMs = M(500), BootSeconds = M(500), ResponsivenessMs = M(99999), SystemDriveFreePercent = M(12.5) });
        Assert.Null(Sub(r, "boot").Score);
        Assert.Null(Sub(r, "responsiveness").Score);
        var storage = Sub(r, "storage");
        Assert.Equal(50, storage.Score);   // free space only
        Assert.Equal(12.5, storage.MetricValue);
        Assert.Equal(HealthScoreConfidence.Medium, storage.Confidence);   // half of the storage evidence is missing
        Assert.Equal(4, r.BasedOn);   // storage, memory, stability, background
        Assert.NotNull(r.Overall);
    }

    [Fact]
    public void UnknownStorageClass_CanDropBelowFourSubScores_NoOverall()
    {
        var r = HealthScoreCalculator.Compute(Healthy() with { Storage = null, Stability = null });
        Assert.Equal(3, r.BasedOn);
        Assert.Null(r.Overall);
        Assert.True(r.NotEnoughMeasurements);
    }

    [Fact]
    public void UnknownStorageClass_WithoutFreeSpace_StorageIsMissingToo()
    {
        var r = HealthScoreCalculator.Compute(Healthy() with { Storage = null, SystemDriveFreePercent = null });
        Assert.Null(Sub(r, "storage").Score);
        Assert.Equal(3, r.BasedOn);
    }

    [Fact]
    public void UnknownRamClass_MemoryPressureIsMissing()
    {
        var r = HealthScoreCalculator.Compute(Healthy() with { Ram = null, MemoryCommitRatio = M(0.99) });
        Assert.Null(Sub(r, "memory").Score);
        Assert.Equal(5, r.BasedOn);
        Assert.Equal(100, r.Overall);
    }

    [Fact]
    public void UndefinedEnumValues_Throw()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => HealthScoreCalculator.Compute(Healthy() with { Storage = (HealthScoreStorageClass)99 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => HealthScoreCalculator.Compute(Healthy() with { Ram = (HealthScoreRamClass)99 }));
    }

    // ---- rounding ----

    [Fact]
    public void Rounding_MidpointGoesAwayFromZero()
    {
        // NVMe boot band 25-45: 32.5 s is exactly 62.5, shown as 63 (MidpointRounding.ToEven would give 62)
        Assert.Equal(63, BootSub(M(32.5)).Score);
    }

    // ---- band constants (change-detector by design: values are copied from the code, so any silent edit fails here) ----

    public static TheoryData<string, double, double> BandConstants() => new()
    {
        { "Hdd.BootHealthy", HealthScoreBands.Hdd.BootHealthy, 60 }, { "Hdd.BootPoor", HealthScoreBands.Hdd.BootPoor, 150 },
        { "Hdd.ResponsivenessHealthy", HealthScoreBands.Hdd.ResponsivenessHealthy, 1500 }, { "Hdd.ResponsivenessPoor", HealthScoreBands.Hdd.ResponsivenessPoor, 6000 },
        { "Hdd.LatencyHealthy", HealthScoreBands.Hdd.LatencyHealthy, 25 }, { "Hdd.LatencyPoor", HealthScoreBands.Hdd.LatencyPoor, 100 },
        { "SataSsd.BootHealthy", HealthScoreBands.SataSsd.BootHealthy, 35 }, { "SataSsd.BootPoor", HealthScoreBands.SataSsd.BootPoor, 80 },
        { "SataSsd.ResponsivenessHealthy", HealthScoreBands.SataSsd.ResponsivenessHealthy, 600 }, { "SataSsd.ResponsivenessPoor", HealthScoreBands.SataSsd.ResponsivenessPoor, 2500 },
        { "SataSsd.LatencyHealthy", HealthScoreBands.SataSsd.LatencyHealthy, 5 }, { "SataSsd.LatencyPoor", HealthScoreBands.SataSsd.LatencyPoor, 30 },
        { "Nvme.BootHealthy", HealthScoreBands.Nvme.BootHealthy, 25 }, { "Nvme.BootPoor", HealthScoreBands.Nvme.BootPoor, 45 },
        { "Nvme.ResponsivenessHealthy", HealthScoreBands.Nvme.ResponsivenessHealthy, 400 }, { "Nvme.ResponsivenessPoor", HealthScoreBands.Nvme.ResponsivenessPoor, 1500 },
        { "Nvme.LatencyHealthy", HealthScoreBands.Nvme.LatencyHealthy, 2 }, { "Nvme.LatencyPoor", HealthScoreBands.Nvme.LatencyPoor, 15 },
        { "Ram4.CommitHealthy", HealthScoreBands.Ram4.CommitHealthy, 0.70 }, { "Ram4.CommitPoor", HealthScoreBands.Ram4.CommitPoor, 0.90 },
        { "Ram8.CommitHealthy", HealthScoreBands.Ram8.CommitHealthy, 0.75 }, { "Ram8.CommitPoor", HealthScoreBands.Ram8.CommitPoor, 0.92 },
        { "Ram16.CommitHealthy", HealthScoreBands.Ram16.CommitHealthy, 0.80 }, { "Ram16.CommitPoor", HealthScoreBands.Ram16.CommitPoor, 0.95 },
        { "Ram32.CommitHealthy", HealthScoreBands.Ram32.CommitHealthy, 0.85 }, { "Ram32.CommitPoor", HealthScoreBands.Ram32.CommitPoor, 0.97 },
        { "FreeSpaceHealthyPercent", HealthScoreBands.FreeSpaceHealthyPercent, 15 }, { "FreeSpacePoorPercent", HealthScoreBands.FreeSpacePoorPercent, 10 },
        { "BackgroundCpuHealthyPercent", HealthScoreBands.BackgroundCpuHealthyPercent, 3 }, { "BackgroundCpuPoorPercent", HealthScoreBands.BackgroundCpuPoorPercent, 15 },
        { "StabilityHealthyPenalty", HealthScoreBands.StabilityHealthyPenalty, 3 }, { "StabilityPoorPenalty", HealthScoreBands.StabilityPoorPenalty, 24 },
        { "RamClass.UpTo4GbBelow", HealthScoreHardware.UpTo4GbBelow, 6 }, { "RamClass.Gb8Below", HealthScoreHardware.Gb8Below, 12 }, { "RamClass.Gb16Below", HealthScoreHardware.Gb16Below, 24 },
    };

    [Theory, MemberData(nameof(BandConstants))]
    public void BandConstant_IsPinned(string name, double actual, double expected) => Assert.True(expected == actual, $"{name}: expected {expected}, got {actual}");

    // ---- missing data ----

    [Theory]
    [InlineData("responsiveness,boot,memory", 3)]
    [InlineData("storage,stability,background", 3)]
    [InlineData("responsiveness", 1)]
    [InlineData("", 0)]
    public void FewerThanFourSubScores_NoOverall(string present, int count)
    {
        var r = HealthScoreCalculator.Compute(Only(present));
        Assert.Null(r.Overall);
        Assert.Null(r.Uncertainty);
        Assert.True(r.NotEnoughMeasurements);
        Assert.Equal(count, r.BasedOn);
        Assert.Equal(count, r.SubScores.Count(s => s.Score is not null));
        Assert.Equal(HealthScoreModel.SubScoreCount, r.SubScores.Count);
    }

    [Theory]
    [InlineData("responsiveness,boot,memory,storage", 4)]
    [InlineData("boot,memory,storage,stability,background", 5)]
    [InlineData("responsiveness,boot,memory,storage,stability,background", 6)]
    [InlineData("responsiveness,boot,stability,background", 4)]
    public void FourOrMoreSubScores_OverallWithBasedOn(string present, int count)
    {
        var r = HealthScoreCalculator.Compute(Only(present));
        Assert.NotNull(r.Overall);
        Assert.NotNull(r.Uncertainty);
        Assert.False(r.NotEnoughMeasurements);
        Assert.Equal(count, r.BasedOn);
    }

    [Fact]
    public void MissingMetric_HasNoScoreNoContributionAndNoConfidence()
    {
        var r = HealthScoreCalculator.Compute(Healthy() with { BootSeconds = null });
        var boot = r.SubScores.Single(s => s.Kind == HealthScoreKind.Boot);
        Assert.Null(boot.Score);
        Assert.Null(boot.Confidence);
        Assert.Null(boot.MetricValue);
        Assert.Equal(0, boot.Contribution);
        Assert.Equal(20, boot.Weight);
        Assert.Equal(5, r.BasedOn);
        Assert.Equal(100, r.Overall);
    }

    [Fact]
    public void Weights_AreRenormalisedOverAvailableSubScores()
    {
        // Responsiveness 100 (w25), Boot 50 (w20), Memory 100 (w20), Background 0 (w5): (2500+1000+2000+0)/70 = 78.57
        var b = HealthScoreBands.For(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16);
        var i = new HealthScoreInput(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16,
            ResponsivenessMs: M(b.ResponsivenessMs.Healthy),
            BootSeconds: M((b.BootSeconds.Healthy + b.BootSeconds.Poor) / 2),
            MemoryCommitRatio: M(b.MemoryCommitRatio.Healthy),
            BackgroundCpuPercent: M(b.BackgroundCpuPercent.Poor));
        var r = HealthScoreCalculator.Compute(i);
        Assert.Equal(79, r.Overall);
        var c = r.SubScores.ToDictionary(s => s.Kind, s => s.Contribution);
        Assert.Equal(25 * 100 / 70.0, c[HealthScoreKind.Responsiveness], 9);
        Assert.Equal(20 * 50 / 70.0, c[HealthScoreKind.Boot], 9);
        Assert.Equal(20 * 100 / 70.0, c[HealthScoreKind.MemoryPressure], 9);
        Assert.Equal(0, c[HealthScoreKind.BackgroundLoad]);
        Assert.Equal(0, c[HealthScoreKind.Storage]);
    }

    [Fact]
    public void Contributions_SumToTheOverallWithinRounding()
    {
        var i = Healthy() with
        {
            ResponsivenessMs = M(900), BootSeconds = M(33), MemoryCommitRatio = M(0.91), SystemDriveFreePercent = M(11),
            Stability = new HealthScoreStabilityInput(5, 1, 0, 30), BackgroundCpuPercent = M(7),
        };
        var r = HealthScoreCalculator.Compute(i);
        Assert.Equal(6, r.BasedOn);
        Assert.InRange(r.SubScores.Sum(s => s.Contribution), r.Overall!.Value - 0.5, r.Overall.Value + 0.5);
    }

    [Fact]
    public void Weights_ArePinned()
    {
        var r = HealthScoreCalculator.Compute(Healthy());
        Assert.Equal(new[] { 25, 20, 20, 15, 15, 5 }, r.SubScores.Select(s => s.Weight));
        Assert.Equal(100, r.SubScores.Sum(s => s.Weight));
        Assert.Equal(Enum.GetValues<HealthScoreKind>(), r.SubScores.Select(s => s.Kind));
    }

    [Theory, MemberData(nameof(Classes))]
    public void HealthyPc_ScoresExactly100(HealthScoreStorageClass s, HealthScoreRamClass ram)
    {
        var r = HealthScoreCalculator.Compute(Healthy(s, ram));
        Assert.Equal(100, r.Overall);
        Assert.Equal(6, r.BasedOn);
        Assert.All(r.SubScores, x => Assert.Equal(100, x.Score));
        Assert.Equal(0, r.Uncertainty);
    }

    [Fact]
    public void EverythingAtThePoorEdge_Scores0()
    {
        var b = HealthScoreBands.For(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16);
        var i = new HealthScoreInput(HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16, M(b.ResponsivenessMs.Poor), M(b.BootSeconds.Poor),
            M(b.MemoryCommitRatio.Poor), M(b.FreeSpacePercent.Poor), M(b.DiskLatencyMs.Poor), new HealthScoreStabilityInput(0, 3, 0, 30), M(b.BackgroundCpuPercent.Poor));
        Assert.Equal(0, HealthScoreCalculator.Compute(i).Overall);
    }

    // ---- determinism, versioning ----

    [Fact]
    public void SameDataAndVersion_SameScore()
    {
        var i = Healthy() with { BootSeconds = M(33, 4, 2, 31), MemoryCommitRatio = M(0.9, 3, 0.02), Stability = new HealthScoreStabilityInput(2, 0, 1, 20) };
        var a = HealthScoreCalculator.Compute(i);
        var b = HealthScoreCalculator.Compute(i with { });
        Assert.Equal(a.Overall, b.Overall);
        Assert.Equal(a.Uncertainty, b.Uncertainty);
        Assert.Equal(a.Version, b.Version);
        Assert.True(a.SubScores.SequenceEqual(b.SubScores));
    }

    [Fact]
    public void ResultRecordsTheModelVersion()
    {
        Assert.Equal("v0", HealthScoreModel.Version);
        Assert.Equal("v0", HealthScoreCalculator.Compute(Healthy()).Version);
        Assert.Equal("v0", HealthScoreCalculator.Compute(new HealthScoreInput(HealthScoreStorageClass.Hdd, HealthScoreRamClass.Gb8)).Version);
    }

    [Fact]
    public void InputRecord_OnlyHasMeasuredProperties()
    {
        var names = typeof(HealthScoreInput).GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name).Where(n => n != "EqualityContract").Order().ToArray();
        string[] expected =
        [
            nameof(HealthScoreInput.BackgroundCpuPercent), nameof(HealthScoreInput.BootSeconds), nameof(HealthScoreInput.DiskLatencyMs),
            nameof(HealthScoreInput.MemoryCommitRatio), nameof(HealthScoreInput.Ram), nameof(HealthScoreInput.ResponsivenessMs),
            nameof(HealthScoreInput.Stability), nameof(HealthScoreInput.Storage), nameof(HealthScoreInput.SystemDriveFreePercent),
        ];
        Assert.Equal(expected.Order().ToArray(), names);
        Assert.DoesNotContain(names, n => n.Contains("Age") || n.Contains("Cpu") && n != "BackgroundCpuPercent" || n.Contains("Fixed") || n.Contains("Problem") || n.Contains("Advice"));
    }

    // ---- confidence and uncertainty ----

    [Theory]
    [InlineData(5, 0.15, HealthScoreConfidence.High)]
    [InlineData(20, 0, HealthScoreConfidence.High)]
    [InlineData(5, 0.16, HealthScoreConfidence.Medium)]
    [InlineData(4, 0, HealthScoreConfidence.Medium)]
    [InlineData(3, 0.4, HealthScoreConfidence.Medium)]
    [InlineData(3, 0.41, HealthScoreConfidence.Low)]
    [InlineData(2, 0, HealthScoreConfidence.Low)]
    [InlineData(1, 0, HealthScoreConfidence.Low)]
    [InlineData(10, 0.5, HealthScoreConfidence.Low)]
    public void Confidence_FromSamplesAndRelativeSpread(int samples, double spreadOfOne, HealthScoreConfidence expected)
    {
        // value 1 ms keeps the relative spread equal to the absolute spread
        var sub = HealthScoreCalculator.Compute(With(Healthy(), "responsiveness", M(1, samples, spreadOfOne))).SubScores.Single(x => x.Kind == HealthScoreKind.Responsiveness);
        Assert.Equal(expected, sub.Confidence);
    }

    [Theory]
    [InlineData(30, HealthScoreConfidence.High)]
    [InlineData(21, HealthScoreConfidence.High)]
    [InlineData(20, HealthScoreConfidence.Medium)]
    [InlineData(7, HealthScoreConfidence.Medium)]
    [InlineData(6, HealthScoreConfidence.Low)]
    [InlineData(1, HealthScoreConfidence.Low)]
    public void StabilityConfidence_FromDaysObserved(int days, HealthScoreConfidence expected)
    {
        var sub = HealthScoreCalculator.Compute(Healthy() with { Stability = new HealthScoreStabilityInput(0, 0, 0, days) }).SubScores.Single(x => x.Kind == HealthScoreKind.Stability);
        Assert.Equal(expected, sub.Confidence);
    }

    [Fact]
    public void StorageConfidence_IsCappedWhenOneInputIsMissing_AndFollowsTheLowestOtherwise()
    {
        HealthScoreConfidence? Conf(HealthScoreInput i) => HealthScoreCalculator.Compute(i).SubScores.Single(x => x.Kind == HealthScoreKind.Storage).Confidence;
        Assert.Equal(HealthScoreConfidence.High, Conf(Healthy()));
        Assert.Equal(HealthScoreConfidence.Medium, Conf(Healthy() with { DiskLatencyMs = null }));
        Assert.Equal(HealthScoreConfidence.Medium, Conf(Healthy() with { SystemDriveFreePercent = null }));
        Assert.Equal(HealthScoreConfidence.Low, Conf(Healthy() with { DiskLatencyMs = M(1, 1) }));
    }

    [Fact]
    public void Uncertainty_GrowsWithSpread_AndLowConfidenceHasAFloor()
    {
        // NVMe boot band 25-45: value 35 +/- 5 swings the score from 75 to 25, so +/- 25 points
        var noisy = HealthScoreCalculator.Compute(With(Healthy(), "boot", M(35, 5, 5)));
        Assert.Equal(25, noisy.SubScores.Single(s => s.Kind == HealthScoreKind.Boot).Uncertainty, 9);
        Assert.Equal(25 * 20 / 100.0, noisy.Uncertainty!.Value, 1);   // Medium/Low floors are below 25; the other five sub-scores are certain

        var lowConfidence = Healthy() with
        {
            ResponsivenessMs = M(300, 1), BootSeconds = M(20, 1), MemoryCommitRatio = M(0.5, 1), SystemDriveFreePercent = M(40, 1), DiskLatencyMs = M(1, 1),
            Stability = new HealthScoreStabilityInput(0, 0, 0, 1), BackgroundCpuPercent = M(1, 1),
        };
        Assert.Equal(HealthScoreModel.LowConfidenceUncertaintyFloor, HealthScoreCalculator.Compute(lowConfidence).Uncertainty);
    }

    // ---- invalid inputs are ignored (treated as missing), never thrown ----

    [Theory]
    [InlineData("boot", double.NaN, 5, 0.0)]
    [InlineData("boot", double.PositiveInfinity, 5, 0.0)]
    [InlineData("boot", -1.0, 5, 0.0)]
    [InlineData("boot", 30.0, 0, 0.0)]
    [InlineData("boot", 30.0, -3, 0.0)]
    [InlineData("boot", 30.0, 5, -1.0)]
    [InlineData("boot", 30.0, 5, double.NaN)]
    [InlineData("memory", -0.5, 5, 0.0)]
    [InlineData("responsiveness", double.NegativeInfinity, 5, 0.0)]
    [InlineData("background", double.NaN, 5, 0.0)]
    public void InvalidMetric_IsIgnored(string key, double value, int samples, double spread)
    {
        var r = HealthScoreCalculator.Compute(With(Healthy(), key, M(value, samples, spread)));
        Assert.Null(r.SubScores.Single(s => s.Kind == KindOf(key)).Score);
        Assert.Equal(5, r.BasedOn);
        Assert.Equal(100, r.Overall);   // the remaining five are healthy
    }

    [Theory]
    [InlineData("free", 150.0)]
    [InlineData("free", -2.0)]
    [InlineData("free", double.NaN)]
    [InlineData("latency", double.NaN)]
    [InlineData("latency", -1.0)]
    public void InvalidStorageInput_FallsBackToTheOtherOne(string key, double value)
    {
        var r = HealthScoreCalculator.Compute(With(Healthy(), key, M(value)));
        var storage = r.SubScores.Single(s => s.Kind == HealthScoreKind.Storage);
        Assert.Equal(100, storage.Score);
        Assert.NotEqual(value, storage.MetricValue);
        Assert.Equal(6, r.BasedOn);
    }

    [Theory]
    [InlineData(-1, 0, 0, 30)]
    [InlineData(0, -1, 0, 30)]
    [InlineData(0, 0, -1, 30)]
    [InlineData(0, 0, 0, 0)]
    [InlineData(0, 0, 0, -3)]
    public void InvalidStability_IsIgnored(int crashes, int bsod, int shutdowns, int days)
    {
        var r = HealthScoreCalculator.Compute(Healthy() with { Stability = new HealthScoreStabilityInput(crashes, bsod, shutdowns, days) });
        Assert.Null(r.SubScores.Single(s => s.Kind == HealthScoreKind.Stability).Score);
        Assert.Equal(5, r.BasedOn);
    }

    private static HealthScoreInput Only(string present)
    {
        var full = Healthy();
        var keep = present.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
        return full with
        {
            ResponsivenessMs = keep.Contains("responsiveness") ? full.ResponsivenessMs : null,
            BootSeconds = keep.Contains("boot") ? full.BootSeconds : null,
            MemoryCommitRatio = keep.Contains("memory") ? full.MemoryCommitRatio : null,
            SystemDriveFreePercent = keep.Contains("storage") ? full.SystemDriveFreePercent : null,
            DiskLatencyMs = keep.Contains("storage") ? full.DiskLatencyMs : null,
            Stability = keep.Contains("stability") ? full.Stability : null,
            BackgroundCpuPercent = keep.Contains("background") ? full.BackgroundCpuPercent : null,
        };
    }
}
