using Revifox.Core;

namespace Revifox.Core.Tests.Gaming;

public sealed class GamingOptimizationAndLeaseTests
{
    private static readonly byte[] TestMacKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private sealed class IndependentWitness : IGameLeaseWitness
    {
        private byte[]? _mac;
        public byte[]? Read() => _mac?.ToArray();
        public void Commit(byte[] inventoryMac) => _mac = inventoryMac.ToArray();
    }

    [Fact]
    public void Interrupted_witness_provisioning_recovers_only_the_committed_inventory()
    {
        using var folder = new LeaseTestFolder();
        var path = Path.Combine(folder.Path, "leases.dat");
        var pending = path + ".pending";
        File.WriteAllBytes(path + ".lock", []);
        var witness = new IndependentWitness();
        TemporaryGameLeaseCoordinator Open() => new(TestMacKey, false, path, witness: witness);

        Assert.Throws<IOException>(() => Open().ProvisionEmptyWitness(
            bytes => File.WriteAllBytes(pending, bytes), () => throw new IOException("Interrupted publication")));
        Assert.NotNull(witness.Read());
        Assert.False(File.Exists(path));
        Assert.Empty(Open().Leases);
        Assert.False(File.Exists(pending));

        File.Delete(path);
        Open().ProvisionEmptyWitness(_ => throw new InvalidOperationException(), () => throw new InvalidOperationException());
        Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
    }

    [Fact]
    public void Independent_witness_detects_replay_or_removal_of_the_entire_file_store()
    {
        using var folder = new LeaseTestFolder();
        var path = Path.Combine(folder.Path, "leases.dat");
        var witness = new IndependentWitness();
        TemporaryGameLeaseCoordinator Open() => new(TestMacKey, true, path, witness: witness);
        var now = DateTimeOffset.UtcNow;
        var setting = new LeaseCapturedSetting("capture", "before", "after", "a", "b");
        Assert.Equal(LeaseOperationOutcome.Acquired, Open().AcquireLease("lease", "game", 1, now, [setting], now).Outcome);
        var old = File.ReadAllBytes(path);
        Assert.Equal(LeaseOperationOutcome.Restored, Open().RestoreLease("lease", _ => ("before", "b"), _ => false).Outcome);
        var current = File.ReadAllBytes(path);
        foreach (var file in Directory.GetFiles(folder.Path)) File.Delete(file);
        Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
        File.WriteAllBytes(path, old);
        File.WriteAllBytes(path + ".pending", old);
        Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
        File.WriteAllBytes(path + ".pending", current);
        Assert.Equal(TemporaryLeaseState.Restored, Assert.Single(Open().Leases).State);
    }

    [Fact]
    public void Guarded_restore_preserves_an_external_edit_at_the_write_boundary()
    {
        var coordinator = new TemporaryGameLeaseCoordinator(TestMacKey, true);
        var now = DateTimeOffset.UtcNow;
        var setting = new LeaseCapturedSetting("capture", "before", "after", "a", "b");
        Assert.Equal(LeaseOperationOutcome.Acquired, coordinator.AcquireLease("lease", "game", 1, now, [setting], now).Outcome);
        var state = ("after", "a");
        var restored = coordinator.RecoverOrphanedLeases((_, _) => false, _ => state, captured =>
        {
            state = ("external", "e");
            if (state != (captured.AppliedValue, captured.PostApplyFingerprint)) return false;
            state = (captured.OriginalValue, captured.OriginalFingerprint!);
            return true;
        });
        Assert.Equal(("lease", LeaseOperationOutcome.ConflictPreservedExternalEdit), Assert.Single(restored));
        Assert.Equal(("external", "e"), state);
    }

    private sealed class LeaseTestFolder : IDisposable
    {
        private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("revifox-leases-witness-");
        internal string Path => _folder.FullName;
        public void Dispose() => _folder.Delete(recursive: true);
    }

    [Fact]
    public void Anchored_inventory_refuses_replayed_snapshot_and_finishes_a_committed_publish()
    {
        var folder = Directory.CreateTempSubdirectory("revifox-leases-anchor-");
        try
        {
            var path = Path.Combine(folder.FullName, "leases.bin");
            var anchor = Path.Combine(folder.FullName, "leases.anchor");
            TemporaryGameLeaseCoordinator Open(bool fixture = true) => new(TestMacKey, fixture, path, anchor);
            var now = DateTimeOffset.UtcNow;
            var setting = new LeaseCapturedSetting("capture", "before", "after", "a", "b");
            Assert.Equal(LeaseOperationOutcome.Acquired, Open().AcquireLease("lease", "game", 1, now, [setting], now).Outcome);
            var old = File.ReadAllBytes(path);
            Assert.Equal(LeaseOperationOutcome.BlockedLiveMutationGated, Open(fixture: false).RestoreLease("lease",
                _ => throw new InvalidOperationException(), (_, _) => throw new InvalidOperationException()).Outcome);
            Assert.Equal(LeaseOperationOutcome.Restored, Open().RestoreLease("lease", _ => ("before", "b"), (_, _) => { }).Outcome);
            var latest = File.ReadAllBytes(path);

            File.WriteAllBytes(path, old);
            Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
            File.WriteAllBytes(path + ".pending", latest);
            Assert.Equal(TemporaryLeaseState.Restored, Assert.Single(Open(fixture: false).Leases).State);
            Assert.False(File.Exists(path + ".pending"));
            Assert.Equal(latest, File.ReadAllBytes(path));
            File.Delete(anchor);
            Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
            File.Delete(path);
            Assert.Throws<InvalidDataException>(() => _ = Open(fixture: false).Leases);
        }
        finally { folder.Delete(recursive: true); }
    }

    [Fact]
    public async Task Game_exit_restoration_waits_for_the_bound_process_lifetime()
    {
        if (!OperatingSystem.IsWindows()) return;
        var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false, RedirectStandardInput = true, CreateNoWindow = true,
        };
        foreach (var arg in new[] { "/d", "/c", "set /p revifox_fixture=" }) start.ArgumentList.Add(arg);
        using var child = System.Diagnostics.Process.Start(start)!;
        try
        {
            var ct = TestContext.Current.CancellationToken;
            var timestamp = new DateTimeOffset(child.StartTime.ToUniversalTime());
            var setting = new LeaseCapturedSetting("capture", "before", "after", "a", "b");
            var coord = new TemporaryGameLeaseCoordinator(TestMacKey, true);
            Assert.Equal(LeaseOperationOutcome.Acquired, coord.AcquireLease("lease", "game", child.Id, timestamp, [setting], timestamp).Outcome);
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            Assert.Equal(LeaseOperationOutcome.NotFound, await coord.RestoreOnGameExitAsync(
                "lease", self, _ => throw new InvalidOperationException(), (_, _) => throw new InvalidOperationException(), ct));
            var state = ("after", "a");
            var restorer = coord.RestoreOnGameExitAsync("lease", child, _ => state, (_, value) => state = (value, "b"), ct);
            Assert.False(restorer.IsCompleted);
            child.StandardInput.Close();
            Assert.Equal(LeaseOperationOutcome.Restored, await restorer.WaitAsync(TimeSpan.FromSeconds(10), ct));
            Assert.Equal(("before", "b"), state);
        }
        finally { if (!child.HasExited) child.Kill(); }
    }

    [Fact]
    public void Persistent_lease_recovers_partial_apply_and_restore_across_fresh_coordinators()
    {
        var folder = Directory.CreateTempSubdirectory("revifox-leases-");
        try
        {
            var path = Path.Combine(folder.FullName, "leases.bin");
            TemporaryGameLeaseCoordinator Open() => new(TestMacKey, true, path);
            var now = DateTimeOffset.UtcNow;
            LeaseCapturedSetting Setting(string name) => new(name, "before", "after", "a", "b");
            var first = Open();
            var (_, receipt, _) = first.AcquireLease("lease", "game", 1, now,
                [Setting("first"), Setting("second"), Setting("unwritten"), Setting("edited")], now);
            Assert.NotNull(receipt);
            Assert.False(first.VerifyReceipt(receipt with { State = TemporaryLeaseState.Restored }));
            Assert.Equal(LeaseOperationOutcome.BlockedOverlappingGameConflict,
                Open().AcquireLease("other", "other", 2, now, [Setting("FIRST")], now).Outcome);

            var values = new Dictionary<string, (string, string)>
            {
                ["first"] = ("after", "a"), ["second"] = ("after", "a"),
                ["unwritten"] = ("before", "b"), ["edited"] = ("external", "e"),
            };
            Assert.Empty(Open().RecoverOrphanedLeases((pid, created) => pid == 1 && created == now,
                key => values[key], (_, _) => throw new InvalidOperationException()));
            Assert.Throws<IOException>(() => Open().RestoreLease("lease", key => values[key], (key, value) =>
            {
                values[key] = (value, "b");
                throw new IOException("Fixture interruption after a successful write.");
            }));

            var restarted = Open();
            Assert.Equal(TemporaryLeaseState.Restoring, Assert.Single(restarted.Leases).State);
            var writes = new List<string>();
            var recovery = restarted.RecoverOrphanedLeases((_, _) => false, key => values[key], (key, value) =>
            {
                writes.Add(key);
                values[key] = (value, "b");
            });
            Assert.Equal(("lease", LeaseOperationOutcome.ConflictPreservedExternalEdit), Assert.Single(recovery));
            Assert.Equal(["second"], writes);
            Assert.Equal(("external", "e"), values["edited"]);
            Assert.Equal(TemporaryLeaseState.ConflictPreservedExternalEdit, Assert.Single(Open().Leases).State);

            var corrupted = File.ReadAllBytes(path);
            corrupted[^1] ^= 1;
            File.WriteAllBytes(path, corrupted);
            Assert.Throws<InvalidDataException>(() => _ = Open().Leases);
        }
        finally { folder.Delete(recursive: true); }
    }

    [Fact]
    public void Restart_preserves_a_new_edit_to_a_setting_already_settled_during_restore()
    {
        var folder = Directory.CreateTempSubdirectory("revifox-leases-progress-");
        try
        {
            TemporaryGameLeaseCoordinator Open() => new(TestMacKey, true, Path.Combine(folder.FullName, "leases.bin"));
            var now = DateTimeOffset.UtcNow;
            var first = new LeaseCapturedSetting("first", "before", "after", "a", "b");
            var second = first with { SettingKey = "second" };
            var third = first with { SettingKey = "third" };
            var state = new Dictionary<string, (string, string)>
            {
                ["first"] = ("after", "a"), ["second"] = ("external", "e"), ["third"] = ("after", "a"),
            };
            Assert.Equal(LeaseOperationOutcome.Acquired, Open().AcquireLease("lease", "game", 1, now, [first, second, third], now).Outcome);
            Assert.Throws<IOException>(() => Open().RestoreLease("lease", key => state[key], (key, value) =>
            {
                if (key == "third") throw new IOException("Fixture interruption before the third restore.");
                state[key] = (value, "b");
            }));
            state["first"] = ("after", "a");
            state["second"] = ("after", "a");
            Assert.Equal(LeaseOperationOutcome.BlockedOverlappingGameConflict,
                Open().AcquireLease("overlap", "other", 2, now, [third], now).Outcome);
            var recovered = Open().RecoverOrphanedLeases((_, _) => true, key => state[key], (key, value) => state[key] = (value, "b"));
            Assert.Equal(("lease", LeaseOperationOutcome.ConflictPreservedExternalEdit), Assert.Single(recovered));
            Assert.Equal(("after", "a"), state["first"]);
            Assert.Equal(("after", "a"), state["second"]);
            Assert.Equal(("before", "b"), state["third"]);
        }
        finally { folder.Delete(recursive: true); }
    }

    [Fact]
    public void T_GAME_02_enforces_exact_precedence_streaming_battery_exclusion_and_bottleneck_classification()
    {
        var game = new GameLibraryEntry("game.cyber", "Sample Game", "game.exe", "fp:game", GameDiscoverySource.Steam);
        var ac = new PowerState(OnAc: true, 100, false, "Balanced");
        var dc = new PowerState(OnAc: false, 50, false, "Balanced");

        // Streaming preference always wins over disabling background capture.
        var streamingPlan = GamingOptimizationPlanner.Resolve(
            game,
            new GlobalGamingPreferences(DisableBackgroundCaptureWhenNotStreaming: true, UsesRecordingOrStreaming: true),
            new PerGameProfileOverride(game.GameId, OverrideDisableBackgroundCapture: true),
            ac,
            new GamingBottleneckEvidence(MedianCpuBusyMs: 14.0, MedianGpuBusyMs: 8.0));

        Assert.False(streamingPlan.EffectiveDisableBackgroundCapture);
        Assert.Equal(GamingBottleneckKind.CpuBound, streamingPlan.Bottleneck);
        Assert.Contains("force-realtime-or-high-process-priority", streamingPlan.BlockedUnsafeRecipes);

        // Battery on DC with PrioritizeBatteryOnDc overrides per-game HighPerformance GPU request.
        var batteryPlan = GamingOptimizationPlanner.Resolve(
            game,
            new GlobalGamingPreferences(PrioritizeBatteryOnDc: true),
            new PerGameProfileOverride(game.GameId, OverrideGpuPreference: WindowsGpuPreference.HighPerformance),
            dc,
            new GamingBottleneckEvidence(ThermalThrottlingObserved: true));

        Assert.Equal(WindowsGpuPreference.PowerSaving, batteryPlan.EffectiveGpuPreference);
        Assert.Equal(GamingBottleneckKind.MemoryOrThermalConstrained, batteryPlan.Bottleneck);

        // Per-game exclusion withholds all optimizations.
        var excluded = GamingOptimizationPlanner.Resolve(
            game,
            new GlobalGamingPreferences(),
            new PerGameProfileOverride(game.GameId, ExcludedFromOptimization: true),
            ac);
        Assert.True(excluded.Excluded);
        Assert.False(excluded.EffectiveDisableBackgroundCapture);
        Assert.Null(excluded.EffectiveGpuPreference);
    }

    [Fact]
    public void T_GAME_02_temporary_lease_is_hard_gated_in_prod_and_handles_overlap_conflict_idempotent_restore_and_orphan_recovery()
    {
        Assert.False(TemporaryGameLeaseCoordinator.LiveTemporaryMutationEnabled);
        var prodCoord = new TemporaryGameLeaseCoordinator(TestMacKey, allowIsolatedFixtureExecution: false);
        var now = new DateTimeOffset(2026, 12, 7, 2, 0, 0, TimeSpan.Zero);
        var setting = new LeaseCapturedSetting("game-dvr.app-capture", "dword:1", "dword:0", "fp:applied");

        var (prodOutcome, prodLease, _) = prodCoord.AcquireLease("l-prod", "g1", 1000, now, [setting], now);
        Assert.Equal(LeaseOperationOutcome.BlockedLiveMutationGated, prodOutcome);
        Assert.Null(prodLease);

        // Isolated fixture mode exercises full lease lifecycle.
        var coord = new TemporaryGameLeaseCoordinator(TestMacKey, allowIsolatedFixtureExecution: true);
        var world = new Dictionary<string, (string Val, string Fp)> { ["game-dvr.app-capture"] = ("dword:0", "fp:applied") };

        var (acq1, lease1, _) = coord.AcquireLease("l-1", "game1", 1001, now, [setting], now);
        Assert.Equal(LeaseOperationOutcome.Acquired, acq1);
        Assert.NotNull(lease1);
        Assert.True(coord.VerifyReceipt(lease1));

        // Overlapping second game targeting the same setting is rejected.
        var (acq2, _, _) = coord.AcquireLease("l-2", "game2", 2002, now, [setting], now);
        Assert.Equal(LeaseOperationOutcome.BlockedOverlappingGameConflict, acq2);

        // Idempotent game-exit restoration restores exact original and stays idempotent on repeat.
        var (rest1, _) = coord.RestoreLease("l-1", k => world[k], (k, orig) => world[k] = (orig, "fp:restored"));
        Assert.Equal(LeaseOperationOutcome.Restored, rest1);
        Assert.Equal("dword:1", world["game-dvr.app-capture"].Val);

        var (restRepeat, _) = coord.RestoreLease("l-1", k => world[k], (k, orig) => world[k] = (orig, "fp:restored"));
        Assert.Equal(LeaseOperationOutcome.AlreadyRestored, restRepeat);

        // External edit during active lease is preserved on Restore (ConflictPreservedExternalEdit).
        world["game-dvr.app-capture"] = ("dword:0", "fp:applied");
        var (acq3, _, _) = coord.AcquireLease("l-3", "game3", 3003, now, [setting], now);
        Assert.Equal(LeaseOperationOutcome.Acquired, acq3);
        world["game-dvr.app-capture"] = ("dword:1", "fp:external-user-edit");
        var (conflictRes, _) = coord.RestoreLease("l-3", k => world[k], (k, orig) => world[k] = (orig, "fp:overwrite"));
        Assert.Equal(LeaseOperationOutcome.ConflictPreservedExternalEdit, conflictRes);
        Assert.Equal("fp:external-user-edit", world["game-dvr.app-capture"].Fp);

        // Orphaned lease recovery after process loss/restart.
        world["game-dvr.app-capture"] = ("dword:0", "fp:applied");
        var (acq4, _, _) = coord.AcquireLease("l-4", "game4", 4004, now, [setting], now);
        Assert.Equal(LeaseOperationOutcome.Acquired, acq4);
        var recovered = coord.RecoverOrphanedLeases((pid, _) => false, k => world[k], (k, orig) => world[k] = (orig, "fp:recovered"));
        Assert.Single(recovered);
        Assert.Equal(("l-4", LeaseOperationOutcome.Restored), recovered[0]);
        Assert.Equal("dword:1", world["game-dvr.app-capture"].Val);
    }
}
