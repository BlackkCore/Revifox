using System.Globalization;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Timeline;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Tests.Shell;

/// <summary>Home reads its data on a worker: the window thread never waits for a slow read, and a newer read wins over an older one.</summary>
public sealed class HomeAsyncReadTests
{
    private sealed class SlowStartupData : IAppData
    {
        private readonly FixtureAppData _f = new(FixtureScenario.Healthy);
        private readonly Queue<(ManualResetEventSlim? Gate, string[] Names)> _reads = new();
        public readonly TaskCompletionSource ReadStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ReadThreadId;

        public void Enqueue(ManualResetEventSlim? gate, params string[] names) => _reads.Enqueue((gate, names));

        public DataSource Source => DataSource.Live;
        public HomeModel LoadHome() => _f.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _f.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => _f.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => false;
        public ReviewModel LoadReview() => new([], CatalogAvailable: false);
        public ResultsModel LoadResults() => new([], NothingAppliedYet: true);
        public TimelineScreen LoadTimeline() => _f.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _f.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => _f.LoadSettingsFacts();

        public StartupModel LoadStartup()
        {
            (ManualResetEventSlim? Gate, string[] Names) read;
            lock (_reads) read = _reads.Dequeue();
            ReadThreadId = Environment.CurrentManagedThreadId;
            ReadStarted.TrySetResult();
            read.Gate?.Wait(TimeSpan.FromSeconds(20));
            return new([.. read.Names.Select(n => new StartupRow(StartupItem.MakeId(StartupSource.RunKeyUser, n), n, "Example Publisher", StartupSource.RunKeyUser, true, null, null, StartupEligibility.EligibleRunEntry))],
                NoScanYet: false, TemplateEntryId: "tpl");
        }
    }

    private static HomeViewModel Home(IAppData data)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.En;
        return new HomeViewModel(new AppServices(new AppSettings(), data, FixtureEngine.Create(true)));
    }

    [Fact]
    public async Task A_slow_startup_read_never_blocks_the_window_thread()
    {
        var data = new SlowStartupData();
        var gate = new ManualResetEventSlim(false);
        data.Enqueue(gate, "Example A");
        var home = Home(data);

        var asked = System.Diagnostics.Stopwatch.StartNew();
        home.Refresh();
        asked.Stop();

        Assert.False(gate.IsSet);
        Assert.True(asked.Elapsed < TimeSpan.FromSeconds(5), "Refresh waited for the read.");
        await data.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        Assert.NotEqual(Environment.CurrentManagedThreadId, data.ReadThreadId);
        Assert.Empty(home.StartupCandidates); // nothing is invented while the read is pending

        data.Enqueue(null, "Example A");
        gate.Set();
        await home.RefreshAsync();
        Assert.Contains(home.StartupCandidates, c => c.PlainName == "Example A");
    }

    [Fact]
    public async Task A_newer_read_wins_over_an_older_slower_one_and_a_closed_page_ignores_both()
    {
        var data = new SlowStartupData();
        var slow = new ManualResetEventSlim(false);
        data.Enqueue(slow, "Old Item");
        data.Enqueue(null, "New Item");
        var home = Home(data);

        var older = home.RefreshAsync();
        await data.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        await home.RefreshAsync(); // the newer one finishes first
        slow.Set();
        await older; // the older one finishes last and must not overwrite

        Assert.Equal(["New Item"], home.StartupCandidates.Select(c => c.PlainName));

        var closing = new SlowStartupData();
        var hold = new ManualResetEventSlim(false);
        closing.Enqueue(hold, "Late Item");
        var closed = Home(closing);
        var pending = closed.RefreshAsync();
        await closing.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        closed.Dispose();
        hold.Set();
        await pending;
        Assert.Empty(closed.StartupCandidates);
    }
}
