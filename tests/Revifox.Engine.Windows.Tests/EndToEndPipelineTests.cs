using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

/// <summary>
/// &amp end-to-end pipeline verification:
/// exercises actual <see cref="ChangeJournal"/>, <see cref="ChangeRunner"/>, <see cref="WindowsSystemAdapter"/>,
/// <see cref="UndoService"/>, <see cref="Recovery"/>, <see cref="AppliedChangesExporter"/>, and
/// <see cref="EngineSettings"/>/<see cref="RegistrySettingMap"/> bijective coverage across domains.
/// </summary>
public sealed class EndToEndPipelineTests
{
    [Fact]
    public void Every_EngineSettings_registry_key_is_bijectively_mapped_and_passes_SecurityDenyList()
    {
        var allowed = EngineSettings.RegistrySettingKeys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        var mapped = RegistrySettingMap.MappedKeys.OrderBy(k => k, StringComparer.Ordinal).ToArray();

        Assert.Equal(allowed, mapped);
        Assert.True(allowed.Length >= 21, $"Expected >= 21 mapped keys, found {allowed.Length}.");

        foreach (var key in allowed)
        {
            Assert.True(RegistrySettingMap.TryResolve(new EngineTargetId(key), out var desc));
            Assert.NotNull(desc);
            Assert.False(SecurityDenyList.IsProtected(key));
            Assert.False(SecurityDenyList.IsProtected(desc.SubKey));
            Assert.False(SecurityDenyList.IsProtected(desc.ValueName));
        }
    }

    [Fact]
    public void Journal_runner_exporter_and_undo_roundtrip_CAT01B_CAT02U_CAT03B_and_preserve_external_conflict()
    {
        var regStore = new FakeRegistryHandleStore()
            .SeedKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR")
            .SeedDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 1)
            .SeedKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo");

        var adapter = new WindowsSystemAdapter(store: regStore);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var runner = new ChangeRunner(journal, adapter);

        var specs = new[]
        {
            new ChangeSpec("disable-game-dvr-capture", 0, new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.GameDvrAppCaptureKey), Value = 0 }, Reversibility.Reversible),
            new ChangeSpec("show-file-extensions", 0, new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.ExplorerShowFileExtensionsKey), Value = 0 }, Reversibility.Reversible),
            new ChangeSpec("disable-advertising-id", 0, new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.PrivacyAdvertisingIdKey), Value = 0 }, Reversibility.Reversible),
        };

        var batch = runner.Run("b-phase4", specs);
        Assert.False(batch.Halted);
        Assert.Equal(3, batch.Changes.Count);
        Assert.All(batch.Changes, c => Assert.Equal(ChangeState.Verified, c.State));

        // All 3 committed verified changes are results of this account; being per-user, none of them reaches the file every account reads.
        var receipt = ResultRecords.From(journal, journal.Changes(), null);
        Assert.Equal(3, receipt.Count);
        Assert.All(receipt, c => Assert.Equal("Verified", c.State));
        Assert.Empty(AppliedChangesExporter.BuildDocument(journal).Changes);

        // Simulate external modification to HideFileExt (distinct from both original 1 and applied 0) before Undo.
        regStore.SeedDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 2);

        var undo = new UndoService(journal, adapter);
        var u01b = undo.Undo(batch.Changes[0].ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, u01b.Verdict);
        Assert.False(regStore.HasValue(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"));

        var u02u = undo.Undo(batch.Changes[1].ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Conflict, u02u.Verdict);
        Assert.Equal(2u, regStore.CurrentDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt"));

        var u03b = undo.Undo(batch.Changes[2].ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, u03b.Verdict);
        Assert.False(regStore.HasValue(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled"));

        // Re-check authenticated journal integrity after full apply + export + undo + conflict.
        Assert.True(journal.Recheck().Ok);
    }

    [Fact]
    public void Interrupted_CAT01B_apply_recovers_on_cold_journal_reopen_without_forward_catalog()
    {
        var regStore = new FakeRegistryHandleStore()
            .SeedDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1);
        var adapter = new WindowsSystemAdapter(store: regStore);
        var spec = new ChangeSpec("disable-game-dvr-capture", 0, new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.GameDvrAppCaptureKey), Value = 0 }, Reversibility.Reversible);

        using var dir = new TempEngineDir();
        using (var journal = ChangeJournal.Open(dir))
        {
            var runner = new ChangeRunner(journal, adapter, new CrashAt(Step.Apply, Phase.After));
            Assert.Throws<SimulatedCrash>(() => runner.Run("b-crash", [spec]));
            Assert.Equal(0u, regStore.CurrentDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"));
        }

        // Cold reopen of journal — Recovery verifies/completes without needing any forward catalog.
        using (var reopened = ChangeJournal.Open(dir))
        {
            Assert.True(reopened.Recheck().Ok);
            var report = Recovery.Run(reopened, adapter);
            Assert.Single(report.Changes);
            Assert.Equal(ChangeState.Verified, Assert.Single(reopened.Changes()).State);
        }
    }

    private sealed class CrashAt(Step step, Phase phase) : IKillPoints
    {
        public void Reached(KillPoint point)
        {
            if (point.Step == step && point.Phase == phase)
                throw new SimulatedCrash(point);
        }
    }
}
