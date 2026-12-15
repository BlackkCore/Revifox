using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.V1;

namespace Revifox.App.Tests;

/// <summary>While one change to Windows runs, no other screen can start one (every apply, undo, install and removal shares the runtime gate).</summary>
public sealed class OperationGateTests
{
    [Fact]
    public async Task While_one_change_runs_no_screen_starts_another_and_each_says_so()
    {
        using var rt = RevifoxRuntime.CreateSimulated();
        var services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy)) { V1 = rt };
        var busy = Strings.Get("OperationInProgress");

        var tweaks = new WinUtilTweaksViewModel(services);
        var undo = new UndoProofViewModel(services);
        var apps = new AppsGridViewModel(services);
        await apps.LoadInstalledInventoryAsync();
        await apps.RefreshAppxAsync();

        // History to undo, made before the gate is taken.
        var tweak = tweaks.EssentialTweaks.First();
        Assert.True(rt.Tweaks.ApplyTweak(tweak.Definition).Succeeded);
        undo.Reload();
        var historyBefore = rt.Journal.GetLatestActions().Select(a => (a.ActionId, a.State)).ToList();

        var card = apps.VisibleCards.First(c => !c.IsInstalled);
        var appx = apps.AppxSections.SelectMany(s => s.Items).First(i => i.IsPresent);

        using (var running = rt.TryBeginOperation())
        {
            Assert.NotNull(running);

            apps.InstallOneCommand.Execute(card);
            Assert.Equal(busy, apps.BannerMessage);
            Assert.False(card.IsInstalled);

            card.IsSelected = true;
            apps.InstallSelectedCommand.Execute(null);
            Assert.Equal(busy, apps.BannerMessage);
            Assert.False(card.IsInstalled);

            appx.IsSelected = true;
            await apps.RunAppxBatchAsync(install: false);
            Assert.Equal(busy, apps.AppxStatusMessage);
            Assert.True(appx.IsPresent);

            tweaks.EssentialTweaks.Skip(1).First().IsSelected = true;
            tweaks.ApplySelectedCommand.Execute(null);
            Assert.Equal(busy, tweaks.StatusMessage);

            undo.UndoAllCommand.Execute(null);
            Assert.Equal(busy, undo.StatusMessage);

            Assert.Equal(historyBefore, rt.Journal.GetLatestActions().Select(a => (a.ActionId, a.State)).ToList());
        }

        // Once the running change ends, the same command goes through.
        card.IsSelected = false;
        apps.InstallOneCommand.Execute(card);
        var done = Strings.Get("AppsStatusDone"); // the inventory reload afterwards replaces the card objects, so check this one's own status
        for (var i = 0; i < 100 && card.StatusText != done; i++) await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Equal(done, card.StatusText);
    }

    [Fact]
    public void Undo_brings_back_Automatic_Delayed_Start_not_plain_Automatic()
    {
        using var rt = RevifoxRuntime.CreateSimulated();
        Assert.Equal(new Revifox.Engine.Windows.V1.ServiceStateSnapshot("MapsBroker", 2, true, true), rt.Backend.ReadService("MapsBroker"));

        var services = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFTweaksServices")!;
        Assert.True(rt.Tweaks.ApplyTweak(services).Succeeded);
        Assert.Equal(3, rt.Backend.ReadService("MapsBroker").StartType);

        Assert.True(rt.Tweaks.UndoAction("tweak.WPFTweaksServices").Restored);
        Assert.Equal(new Revifox.Engine.Windows.V1.ServiceStateSnapshot("MapsBroker", 2, true, true), rt.Backend.ReadService("MapsBroker"));
    }
}
