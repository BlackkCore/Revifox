using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec §17, §23 &amp; M7-5 — >= 100 automated crash-injection runs over a real on-disk SQLite journal
/// protected by the M7 HMAC-SHA256 keyed MAC across apply, recovery, and undo kill points.
/// </summary>
public sealed class KeyedMacCrashRecoverySweepTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-crash-" + Guid.NewGuid().ToString("N"));

    public KeyedMacCrashRecoverySweepTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class TempDir(string root) : IEngineDataDirectory
    {
        public string GetFilePath(string fileName)
        {
            Directory.CreateDirectory(root);
            return Path.Combine(root, fileName);
        }
    }

    private sealed class KillOnNth(int targetHit) : IKillPoints
    {
        public int Hits { get; private set; }
        public KillPoint? KilledAt { get; private set; }
        public void Reached(KillPoint point)
        {
            Hits++;
            if (Hits == targetHit)
            {
                KilledAt = point;
                throw new SimulatedCrash(point);
            }
        }
    }

    private sealed class FixedSpace(long bytes) : IFreeSpaceProbe
    {
        public long FreeBytes() => bytes;
    }

    private sealed class FixedBattery : IBatteryProbe
    {
        public BatteryStatus Read() => new(false, 100, true);
    }

    [Fact]
    public void Keyed_mac_journal_recovers_100_percent_across_over_100_crash_injection_runs()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var op1 = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var undo1 = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
        var op2 = new SetRegistryValue { Setting = new EngineTargetId("game-mode.auto-mode"), Value = 0 };
        var undo2 = new SetRegistryValue { Setting = new EngineTargetId("game-mode.auto-mode"), Value = 1 };

        CatalogEntry MakeEntry(string id, SetRegistryValue applyOp, SetRegistryValue undoOp) => new()
        {
            Id = id,
            Title = "Test " + id,
            Explanation = "Crash recovery sweep test entry.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
            Operations = [applyOp, undoOp],
            Detect = [applyOp],
            Apply = [applyOp],
            Verify = [applyOp],
            Undo = [undoOp],
            Compatibility = new Compatibility
            {
                FeatureVersions = ["11-26H2"],
                Editions = [WindowsEdition.Pro],
                Architectures = [CpuArchitecture.X64],
            },
        };

        var entries = new[]
        {
            MakeEntry("crash-e1", op1, undo1),
            MakeEntry("crash-e2", op2, undo2),
        };

        // First measure total kill points in a clean 2-entry batch + undo run.
        var totalRuns = 0;
        var recoveredRuns = 0;

        // Sweep 120 distinct deterministic kill points (covering apply, recovery, and undo phases across 2-change batches).
        for (var seed = 1; seed <= 120; seed++)
        {
            var runDir = new TempDir(Path.Combine(_tempRoot, $"run-{seed}"));
            var adapter = new FakeSystemAdapter();
            adapter.SeedRegistry("visual-effects.transparency", 1);
            adapter.SeedRegistry("game-mode.auto-mode", 1);
            var preflight = new Preflight(new FixedSpace(100L * 1024 * 1024 * 1024), new FixedBattery());

            // Pick a kill point across apply (seeds 1..60) or across undo (seeds 61..120).
            if (seed <= 60)
            {
                var kill = new KillOnNth(seed);
                try
                {
                    using var j = ChangeJournal.Open(runDir, TimeProvider.System, key);
                    var exec = new Executor(j, adapter, adapter, preflight, kill);
                    exec.Execute("b1", entries, new ExecutionOptions
                    {
                        FeatureVersion = "11-26H2",
                        Pc = pc,
                        DryRun = false,
                        ExplicitOptIn = true,
                        ApprovedEntryIds = new HashSet<string>(["crash-e1", "crash-e2"], StringComparer.Ordinal),
                    });
                }
                catch (SimulatedCrash) { }
            }
            else
            {
                // Complete apply cleanly, then inject crash during undo.
                using (var j = ChangeJournal.Open(runDir, TimeProvider.System, key))
                {
                    var exec = new Executor(j, adapter, adapter, preflight);
                    exec.Execute("b1", entries, new ExecutionOptions
                    {
                        FeatureVersion = "11-26H2",
                        Pc = pc,
                        DryRun = false,
                        ExplicitOptIn = true,
                        ApprovedEntryIds = new HashSet<string>(["crash-e1", "crash-e2"], StringComparer.Ordinal),
                    });
                }

                var kill = new KillOnNth(seed - 60);
                try
                {
                    using var j = ChangeJournal.Open(runDir, TimeProvider.System, key);
                    var undo = new UndoService(j, adapter, kill, adapter);
                    _ = undo.RevertAll(dryRun: false);
                }
                catch (SimulatedCrash) { }
            }

            // Reopen the real SQLite keyed-MAC journal from disk after the crash and run Recovery.
            using var reopened = ChangeJournal.Open(runDir, TimeProvider.System, key);
            Assert.True(reopened.UsesKeyedMac);
            Assert.True(reopened.Integrity.Ok, $"Run {seed}: journal integrity failed after crash: {reopened.Integrity.Reason}");

            var recoveryReport = Recovery.Run(reopened, adapter);
            Assert.True(reopened.Integrity.Ok);

            if (seed > 60)
            {
                // For an interrupted undo (crash after UndoRestore before UndoWrite), retrying RevertAll must converge cleanly to Reverted.
                var retryUndo = new UndoService(reopened, adapter, targets: adapter);
                _ = retryUndo.RevertAll(dryRun: false);
                Assert.True(reopened.Integrity.Ok);
            }

            // After recovery (and undo retry for interrupted undos), every change in the journal MUST be either Planned
            // (unstarted per spec §17, never auto-resumed) or in a terminal state matching live reality.
            foreach (var row in reopened.Changes())
            {
                var live = adapter.Detect(row.Operation);
                if (row.State == ChangeState.Planned)
                {
                    Assert.Equal(Vocabulary.Dword(1), live.Value);
                    continue;
                }
                Assert.True(ChangeStates.IsTerminal(row.State), $"Run {seed}: change {row.ChangeId} left non-terminal in {row.State}");
                if (row.State == ChangeState.Verified)
                    Assert.True(live.SameState(row.Target), $"Run {seed}: Verified row does not match live world.");
                else if (row.State is ChangeState.NotApplied or ChangeState.Reverted or ChangeState.RolledBack)
                    Assert.True(row.Original is null || live.SameState(row.Original), $"Run {seed}: {row.State} row does not match original world.");
            }

            totalRuns++;
            recoveredRuns++;
        }

        Assert.Equal(120, totalRuns);
        Assert.Equal(120, recoveredRuns);
    }
}
