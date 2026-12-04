using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Time.Testing;
using Microsoft.Win32;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.Windows.Tests;

namespace Revifox.Watcher.Tests;

public sealed class WatcherRunTests : IDisposable
{
    private static readonly DateTimeOffset Day = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly string _dir = Directory.CreateTempSubdirectory("revifox-watcher-").FullName;
    private readonly MeasurementStore _store;

    public WatcherRunTests() => _store = MeasurementStore.Open(Path.Combine(_dir, "m.db"));

    public void Dispose()
    {
        _store.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static EventRecordData E27(DateTimeOffset t) => new(27, "Microsoft-Windows-Kernel-Boot", t, ["0"]);
    private static EventRecordData E100(DateTimeOffset t) => new(100, "Microsoft-Windows-Diagnostics-Performance", t, ["31000", "12000", "19000", "14"]);
    private static EventRecordData WuInstalled(DateTimeOffset t, string title) => new(19, "Microsoft-Windows-WindowsUpdateClient", t, [title]);
    private static EventRecordData MsiInstalled(DateTimeOffset t, string product) => new(11707, "MsiInstaller", t, [$"Product: {product} -- Installation completed successfully."]);

    private const string Cv = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static FakeEventSource TwoPairedBoots() => new FakeEventSource()
        .On("Kernel-Boot", new EventQueryResult(SourceStatus.Ok, [E27(Day.AddHours(8)), E27(Day.AddHours(20))]))
        .On("[System[EventID=100]]", new EventQueryResult(SourceStatus.Ok, [E100(Day.AddHours(8).AddMinutes(2)), E100(Day.AddHours(20).AddMinutes(2))]));

    /// <summary>A fake PC whose every step reads fine: OS keys, the three Run keys, one startup item, one app plus an update entry and a hidden component.</summary>
    private static FakeRegistryReader Pc(string build = "26300", bool hkcuRun = true)
    {
        var r = new FakeRegistryReader()
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "CurrentBuildNumber", build)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "UBR", 100)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "DisplayVersion", "26H2")
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "EditionID", "Pro")
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled", 1)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled", 1)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Run, "FakeTool", "\"C:\\Fake\\tool.exe\"")
            .AddKey(RegistryHive.LocalMachine, RegistryView.Registry32, Run)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Uninstall + @"\FakeApp", "DisplayName", "Fake App");
        if (hkcuRun) r.SetValue(RegistryHive.CurrentUser, RegistryView.Registry64, Run, "FakeUserTool", "\"C:\\Fake\\user.exe\"");
        return r;
    }

    private static FakeRegistryReader WithApp(FakeRegistryReader r, string key, string name, params (string Name, object Value)[] extra)
    {
        r.SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, $@"{Uninstall}\{key}", "DisplayName", name);
        foreach (var (n, v) in extra) r.SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, $@"{Uninstall}\{key}", n, v);
        return r;
    }

    private static WatcherInputs Inputs(FakeEventSource? events = null, FakeRegistryReader? registry = null, FakeDirectoryLister? folders = null,
        Func<ReaderResult<PowerState>>? power = null) =>
        new(events ?? TwoPairedBoots(), registry ?? Pc(), folders ?? new FakeDirectoryLister(),
            power ?? (() => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced"))), () => 14400); // 4 h: the session start matches the latest fake boot (Day+20h) when the clock reads Day+1d

    [Fact]
    public void Execute_StoresBootsAndRecordsRun()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));

        var run = WatcherRun.Execute(Inputs(), _store, clock);

        var boots = _store.GetBoots();
        Assert.Equal(2, boots.Count);
        Assert.All(boots, b => Assert.Equal(BootType.Cold, b.Type));
        var last = _store.GetLastRun()!;
        Assert.Equal(SourceStatus.Ok, last.BootPerfStatus);
        Assert.Equal(clock.GetUtcNow(), last.RunAtUtc);
        Assert.Equal(2, last.BootsRead);
        Assert.Equal(2, last.BootsStored);
        Assert.Equal(last, run.Run);
    }

    [Fact]
    public void Execute_AccessDenied_RecordsRunAndStoresNoBoots_OtherStepsStillRun()
    {
        var denied = new FakeEventSource().On("[System[EventID=100]]", new EventQueryResult(SourceStatus.AccessDenied, []));

        var run = WatcherRun.Execute(Inputs(denied), _store, new FakeTimeProvider(Day));

        Assert.Empty(_store.GetBoots());
        var last = _store.GetLastRun()!;
        Assert.Equal(SourceStatus.AccessDenied, last.BootPerfStatus);
        Assert.Equal(0, last.BootsRead);
        Assert.Equal(last, run.Run);
        // 4 event readers + startup + apps + OS + power are fine on the fake PC; conditions are skipped (no real boot time, boot log denied).
        Assert.Equal("boot-perf=AccessDenied boots-read=0 boots-stored=0 boot-type-events=0 comparable=0 sources-ok=8 sources-denied=1 sources-na=0 events=0 snapshots=2", WatcherRun.Summary(run));
        Assert.Null(_store.GetLastConditions());
    }

    [Fact]
    public void Execute_Twice_IsIdempotent()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));

        var second = WatcherRun.Execute(Inputs(), _store, clock);

        // Boots are keyed by boot time, so the second run updates the same rows.
        Assert.Equal(2, _store.GetBoots().Count);
        // Runs are keyed by run time: a later run is a new row, and GetLastRun returns it.
        Assert.Equal(second.Run, _store.GetLastRun());
        Assert.Equal(Day.AddDays(1).AddHours(1), second.Run.RunAtUtc);
        // BootsStored counts rows inserted-or-updated, so an unchanged re-run still reports 2.
        Assert.Equal(2, second.Run.BootsStored);
    }

    [Theory]
    [InlineData(SourceStatus.Ok, 0)]
    [InlineData(SourceStatus.AccessDenied, 2)]
    [InlineData(SourceStatus.LogMissing, 1)]
    [InlineData(SourceStatus.NotAvailable, 1)]
    [InlineData(SourceStatus.ReadError, 1)]
    public void ExitCodeFor_MapsStatus(SourceStatus status, int expected) =>
        Assert.Equal(expected, WatcherRun.ExitCodeFor(status));

    [Fact]
    public void Summary_HasNoNamesAndExactShape() =>
        Assert.Equal("boot-perf=Ok boots-read=48 boots-stored=48 boot-type-events=5 comparable=3 sources-ok=6 sources-denied=1 sources-na=2 events=17 snapshots=1",
            WatcherRun.Summary(new WatcherSummary(new RunRecord(Day, SourceStatus.Ok, 48, 48), 5, 3, 6, 1, 2, 17, 1)));

    [Fact]
    public void Execute_Comparable_CountsOnlyColdBootsWithDuration()
    {
        // Cold+duration, Cold+null duration (no matching field values), Unknown+duration (no event 27).
        var source = new FakeEventSource()
            .On("Kernel-Boot", new EventQueryResult(SourceStatus.Ok, [E27(Day.AddHours(8)), E27(Day.AddHours(14))]))
            .On("[System[EventID=100]]", new EventQueryResult(SourceStatus.Ok,
            [
                E100(Day.AddHours(8).AddMinutes(2)),
                new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", Day.AddHours(14).AddMinutes(2), []),
                E100(Day.AddHours(20).AddMinutes(2)),
            ]));

        var summary = WatcherRun.Execute(Inputs(source), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(3, summary.Run.BootsRead);
        Assert.Equal(1, summary.Comparable);
    }

    [Fact]
    public void Execute_BootTypeEvents_ReflectsEventsReturnedByTheSource()
    {
        var summary = WatcherRun.Execute(Inputs(), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(2, summary.BootTypeEvents);
        Assert.Equal(2, summary.Comparable);
        Assert.Equal("boot-perf=Ok boots-read=2 boots-stored=2 boot-type-events=2 comparable=2 sources-ok=8 sources-denied=0 sources-na=0 events=0 snapshots=2", WatcherRun.Summary(summary));
    }

    [Fact]
    public void Execute_EventReaders_StoreTheirEventsAndCountInsertedRows()
    {
        var source = TwoPairedBoots()
            .On("WindowsUpdateClient", new EventQueryResult(SourceStatus.Ok, [WuInstalled(Day.AddHours(3), "2026-11 Cumulative Update")]))
            .On("MsiInstaller", new EventQueryResult(SourceStatus.Ok, [MsiInstalled(Day.AddHours(4), "Fake Tool 1.0")]));

        var summary = WatcherRun.Execute(Inputs(source), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(2, summary.Events);
        var kinds = _store.GetTimelineEvents().Select(e => e.Kind).ToList();
        Assert.Equal([TimelineEventKind.WindowsUpdateInstalled, TimelineEventKind.SoftwareInstalled], kinds);
    }

    [Fact]
    public void Execute_FirstRun_BaselinesSnapshotsWithoutEvents_AndSecondIdenticalRunInsertsNothing()
    {
        var source = TwoPairedBoots().On("WindowsUpdateClient", new EventQueryResult(SourceStatus.Ok, [WuInstalled(Day.AddHours(3), "2026-11 Cumulative Update")]));
        var clock = new FakeTimeProvider(Day.AddDays(1));

        var first = WatcherRun.Execute(Inputs(source), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        var second = WatcherRun.Execute(Inputs(source), _store, clock);

        Assert.Equal(1, first.Events); // only the event reader's row; the startup/app baselines emit no events
        Assert.Equal(2, first.Snapshots);
        Assert.Equal(0, second.Events);
        Assert.Equal(2, second.Snapshots);
        Assert.Single(_store.GetTimelineEvents());
    }

    [Fact]
    public void Execute_NewAppAndStartupItemOnLaterRun_EmitSnapshotEventsNotCountedAsReaderEvents()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        var pc = WithApp(Pc(), "FakeApp2", "Second App");
        pc.SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Run, "NewTool", "\"C:\\Fake\\new.exe\"");

        var second = WatcherRun.Execute(Inputs(registry: pc), _store, clock);

        Assert.Equal(0, second.Events);
        var kinds = _store.GetTimelineEvents().Select(e => e.Kind).Order().ToList();
        Assert.Equal([TimelineEventKind.SoftwareInstalled, TimelineEventKind.StartupItemAdded], kinds);
    }

    [Fact]
    public void Execute_UpdateAndSystemComponentEntries_NeverReachTheAppSnapshot()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        var pc = WithApp(Pc(), "FakeUpdate", "Fake Update (KB1)", ("ParentKeyName", "OperatingSystem"));
        WithApp(pc, "FakeHidden", "Fake Hidden Component", ("SystemComponent", 1));

        WatcherRun.Execute(Inputs(registry: pc), _store, clock);
        Assert.Empty(_store.GetTimelineEvents()); // a recorded update/component would show up as SoftwareInstalled

        clock.Advance(TimeSpan.FromHours(1));
        WithApp(pc, "FakeReal", "Fake Real App");
        WatcherRun.Execute(Inputs(registry: pc), _store, clock);
        var added = Assert.Single(_store.GetTimelineEvents());
        Assert.Equal(TimelineEventKind.SoftwareInstalled, added.Kind);
        Assert.Contains("Fake Real App", added.Title);
    }

    [Fact]
    public void Execute_PartialStartupRead_RecordsNoStartupSnapshot()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        // HKLM Run is denied now: reading would see no items, and recording that would remove "FakeTool".
        var pc = Pc().Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Run);

        var second = WatcherRun.Execute(Inputs(registry: pc), _store, clock);

        Assert.Equal(1, second.Snapshots); // apps only
        Assert.Equal(1, second.SourcesDenied);
        Assert.Equal(7, second.SourcesOk);
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.StartupItemRemoved);
    }

    [Fact]
    public void WhenAnUnimplementedStartupSourceStartsReturningData_SnapshotMustBeRebaselined()
    {
        // Tripwire: a newly implemented source would flood StartupItemAdded on its first snapshot, and (if later denied) mass StartupItemRemoved.
        // If this fails, add the source to StartupItemReader.ImplementedSources only together with a re-baseline plan (see the TODO there).
        var detail = StartupItemReader.ReadDetailed(Pc(), new FakeDirectoryLister());
        var okSources = detail.SourceStatuses.Where(kv => kv.Value == SourceStatus.Ok).Select(kv => kv.Key).Order().ToList();
        Assert.Equal(StartupItemReader.ImplementedSources.Order().ToList(), okSources);
        foreach (var source in Enum.GetValues<StartupSource>().Except(StartupItemReader.ImplementedSources))
        {
            Assert.Equal(SourceStatus.NotAvailable, detail.SourceStatuses[source]);
            Assert.DoesNotContain(detail.Items, i => i.Source == source);
        }
    }

    [Fact]
    public void Execute_UnimplementedStartupSources_DoNotBlockTheSnapshot()
    {
        var summary = WatcherRun.Execute(Inputs(), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(2, summary.Snapshots); // startup + apps
        Assert.Equal(0, summary.SourcesNa);
    }

    [Fact]
    public void Execute_AbsentHkcuRunKey_StillRecordsTheStartupSnapshot()
    {
        // No HKCU Run key at all means "no entries there": the list is complete, so the snapshot is recorded (it must not stay unrecorded forever).
        var summary = WatcherRun.Execute(Inputs(registry: Pc(hkcuRun: false)), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(2, summary.Snapshots); // startup + apps
        Assert.Equal(0, summary.SourcesNa);
        Assert.Equal(8, summary.SourcesOk);
    }

    [Fact]
    public void Execute_AbsentWow64RunKeyAndMissingStartupFolder_StillRecordsTheStartupSnapshot()
    {
        var pc = new FakeRegistryReader()
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Run, "FakeTool", "tool.exe");
        var folders = new FakeDirectoryLister(); // a missing folder is reported by the lister as Ok and empty
        var clock = new FakeTimeProvider(Day.AddDays(1));

        WatcherRun.Execute(Inputs(registry: pc, folders: folders), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        pc.SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Run, "NewTool", "new.exe");
        WatcherRun.Execute(Inputs(registry: pc, folders: folders), _store, clock);

        Assert.Equal(TimelineEventKind.StartupItemAdded, Assert.Single(_store.GetTimelineEvents()).Kind);
    }

    [Fact]
    public void Execute_UnreadableStartupFolder_SkipsTheStartupSnapshot_NoRemovals()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(folders: new FakeDirectoryLister { Machine = ReaderResult<IReadOnlyList<string>>.Ok(["Shared.lnk"]) }), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));

        var second = WatcherRun.Execute(Inputs(folders: new FakeDirectoryLister { Machine = ReaderResult<IReadOnlyList<string>>.NotAvailable([]) }), _store, clock);

        Assert.Equal(1, second.Snapshots); // apps only
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.StartupItemRemoved);
    }

    [Fact]
    public void Execute_AbsentHkcuAndWow64UninstallKeys_StillRecordTheAppSnapshot()
    {
        // Pc() has only the HKLM 64-bit Uninstall key; the other two views are absent and must not block the snapshot.
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var first = WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        WatcherRun.Execute(Inputs(registry: WithApp(Pc(), "FakeApp2", "Second App")), _store, clock);

        Assert.Equal(2, first.Snapshots);
        Assert.Equal(TimelineEventKind.SoftwareInstalled, Assert.Single(_store.GetTimelineEvents()).Kind);
    }

    [Fact]
    public void Execute_DeniedUninstallView_SkipsTheAppSnapshot_NoRemovalEvents()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var wow = Pc();
        wow.SetValue(RegistryHive.LocalMachine, RegistryView.Registry32, $@"{Uninstall}\WowApp", "DisplayName", "Wow App");
        WatcherRun.Execute(Inputs(registry: wow), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        // The 32-bit view is denied now: the list would hold only "Fake App", and recording it would remove "Wow App".
        var second = WatcherRun.Execute(Inputs(registry: Pc().Deny(RegistryHive.LocalMachine, RegistryView.Registry32, Uninstall)), _store, clock);

        Assert.Equal(1, second.Snapshots); // startup only
        Assert.Equal(1, second.SourcesDenied);
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.SoftwareRemoved);
    }

    [Fact]
    public void Execute_ReadErrorOnAnUninstallView_SkipsTheAppSnapshot_NoRemovalEvents_CountedAsNa()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var wow = Pc();
        wow.SetValue(RegistryHive.LocalMachine, RegistryView.Registry32, $@"{Uninstall}\WowApp", "DisplayName", "Wow App");
        WatcherRun.Execute(Inputs(registry: wow), _store, clock);
        clock.Advance(TimeSpan.FromMinutes(10)); // stays within the conditions tolerance, so only the uninstall view counts as na
        // An IOException (not an absent key) while listing the 32-bit view: the list would be partial and "Wow App" would read as removed.
        var second = WatcherRun.Execute(Inputs(registry: Pc().Fail(RegistryHive.LocalMachine, RegistryView.Registry32, Uninstall)), _store, clock);

        Assert.Equal(1, second.Snapshots); // startup only
        Assert.Equal(0, second.SourcesDenied);
        Assert.Equal(1, second.SourcesNa);
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.SoftwareRemoved);
    }

    [Fact]
    public void Execute_ReadErrorOnARunKey_SkipsTheStartupSnapshot_NoRemovalEvents()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        var second = WatcherRun.Execute(Inputs(registry: Pc().Fail(RegistryHive.CurrentUser, RegistryView.Registry64, Run)), _store, clock);

        Assert.Equal(1, second.Snapshots); // apps only
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.StartupItemRemoved);
    }

    [Fact]
    public void Execute_ReadErrorOnAStartupApprovedKey_SkipsTheStartupSnapshot()
    {
        var approved = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        var second = WatcherRun.Execute(Inputs(registry: Pc().Fail(RegistryHive.CurrentUser, RegistryView.Registry64, approved)), _store, new FakeTimeProvider(Day.AddDays(1)));
        Assert.Equal(1, second.Snapshots); // apps only
    }

    [Fact]
    public void Execute_CompleteButEmptyAppList_IsNeverRecorded_NoBaselineThenFlood()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        // The Uninstall key is readable but nothing in it has a usable DisplayName: an app-less Windows is not believable.
        var empty = Pc().SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Uninstall + @"\FakeApp", "DisplayName", 5);
        var first = WatcherRun.Execute(Inputs(registry: empty), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        var second = WatcherRun.Execute(Inputs(), _store, clock);

        Assert.Equal(1, first.Snapshots); // startup only
        Assert.Equal(2, second.Snapshots); // the first real list is the baseline: no SoftwareInstalled flood
        Assert.DoesNotContain(_store.GetTimelineEvents(), e => e.Kind == TimelineEventKind.SoftwareInstalled);
    }

    [Fact]
    public void Execute_BootPerfOk_ExitCodeStaysZeroWhateverTheExtraStepsDo()
    {
        var source = TwoPairedBoots();
        source.Default = new EventQueryResult(SourceStatus.AccessDenied, []);
        var pc = Pc().Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Run).Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Cv);

        var summary = WatcherRun.Execute(Inputs(source, pc, power: () => throw new InvalidOperationException()), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(SourceStatus.Ok, summary.Run.BootPerfStatus);
        Assert.True(summary.SourcesDenied + summary.SourcesNa >= 6);
        Assert.Equal(0, WatcherRun.ExitCodeFor(summary.Run.BootPerfStatus));
    }

    [Fact]
    public void Execute_BootHistoryThrowing_EscapesSoTheProgramExitsOne() =>
        Assert.Throws<InvalidOperationException>(() =>
            WatcherRun.Execute(Inputs(new FakeEventSource().Throw("Kernel-Boot")), _store, new FakeTimeProvider(Day)));

    [Fact]
    public void Execute_AllEventReadersDenied_CountsThemAndOtherStepsStillRecord()
    {
        var source = TwoPairedBoots();
        source.Default = new EventQueryResult(SourceStatus.AccessDenied, []);

        var summary = WatcherRun.Execute(Inputs(source), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(5, summary.SourcesDenied); // 4 readers + the skipped conditions step
        Assert.Equal(4, summary.SourcesOk);
        Assert.Equal(0, summary.Events);
        Assert.Equal(2, summary.Snapshots);
        Assert.Null(_store.GetLastConditions()); // update history unreadable: "no servicing" would be a guess
        Assert.Equal(2, _store.GetBoots().Count);
    }

    [Fact]
    public void Execute_RegistryDenied_StartupAppsAndOsAreDenied_ConditionsSkipped_EventsStillStored()
    {
        var pc = Pc()
            .Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Run)
            .Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Uninstall)
            .Deny(RegistryHive.LocalMachine, RegistryView.Registry32, Uninstall)
            .Deny(RegistryHive.CurrentUser, RegistryView.Registry64, Uninstall)
            .Deny(RegistryHive.LocalMachine, RegistryView.Registry64, Cv);
        var source = TwoPairedBoots().On("MsiInstaller", new EventQueryResult(SourceStatus.Ok, [MsiInstalled(Day.AddHours(4), "Fake Tool 1.0")]));

        var summary = WatcherRun.Execute(Inputs(source, pc), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(3, summary.SourcesDenied);
        Assert.Equal(0, summary.Snapshots);
        Assert.Equal(1, summary.Events);
        Assert.Null(_store.GetLastConditions());
    }

    [Fact]
    public void Execute_PowerNotAvailable_IsCountedAndConditionsKeepUnknownPowerFields()
    {
        var summary = WatcherRun.Execute(Inputs(power: () => ReaderResult<PowerState>.NotAvailable()), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(1, summary.SourcesNa);
        var c = _store.GetLastConditions()!;
        Assert.Null(c.OnAc);
        Assert.Null(c.PowerMode);
        Assert.Equal(26300, c.OsBuild);
        Assert.True(c.FastStartupEffective);
    }

    [Fact]
    public void Execute_ExceptionInOneStep_IsCountedAsNa_AndTheOthersStillRun()
    {
        var source = TwoPairedBoots()
            .Throw("MsiInstaller")
            .On("WindowsUpdateClient", new EventQueryResult(SourceStatus.Ok, [WuInstalled(Day.AddHours(3), "2026-11 Cumulative Update")]));

        var summary = WatcherRun.Execute(Inputs(source, power: () => throw new InvalidOperationException("secret path C:\\Users\\x")), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Equal(2, summary.SourcesNa); // msi reader + power seam
        Assert.Equal(6, summary.SourcesOk);
        Assert.Equal(1, summary.Events);
        Assert.NotNull(_store.GetLastConditions());
        Assert.DoesNotContain("secret", WatcherRun.Summary(summary));
    }

    [Fact]
    public void Execute_RecordsOsBuild_ChangeEmitsEvent()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromHours(1));
        WatcherRun.Execute(Inputs(registry: Pc("26301")), _store, clock);

        var e = Assert.Single(_store.GetTimelineEvents());
        Assert.Equal(TimelineEventKind.OsBuildChanged, e.Kind);
    }

    [Theory]
    [InlineData("2026-11 Cumulative Update for Windows", true)]
    [InlineData("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", false)]
    public void Execute_Conditions_UseOnlyServicingRelevantUpdatesAgainstTheLatestBoot(string title, bool servicing)
    {
        // Latest boot is Day+20h; the update landed 10 minutes before it.
        var source = TwoPairedBoots().On("WindowsUpdateClient", new EventQueryResult(SourceStatus.Ok, [WuInstalled(Day.AddHours(20).AddMinutes(-10), title)]));

        WatcherRun.Execute(Inputs(source), _store, new FakeTimeProvider(Day.AddDays(1)));

        var c = _store.GetLastConditions()!;
        Assert.Equal(servicing, c.UpdateServicingDuringBoot);
        Assert.Equal(true, c.OnAc);
        Assert.Equal("Balanced", c.PowerMode);
        Assert.Equal(14400, c.UptimeSeconds);
    }

    [Fact]
    public void Execute_UpdateHistoryNotAvailable_RecordsNoConditionsRow_CountedAsNa()
    {
        var source = TwoPairedBoots().On("WindowsUpdateClient", new EventQueryResult(SourceStatus.NotAvailable, []));

        var summary = WatcherRun.Execute(Inputs(source), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Null(_store.GetLastConditions());
        Assert.Equal(2, summary.SourcesNa); // update reader + conditions
        Assert.Equal(0, summary.SourcesDenied);
    }

    [Fact]
    public void Execute_UpdateHistoryThrowing_RecordsNoConditionsRow()
    {
        var summary = WatcherRun.Execute(Inputs(TwoPairedBoots().Throw("WindowsUpdateClient")), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Null(_store.GetLastConditions());
        Assert.Equal(2, summary.SourcesNa);
    }

    [Fact]
    public void Execute_BootHistoryDenied_StandardUser_RecordsNoConditionsRow_EvenWhenTheOsIsReadable()
    {
        // Without boot history the boot time would be "now - uptime", which is the kernel session under Fast Startup, not the visible boot.
        var denied = new FakeEventSource().On("[System[EventID=100]]", new EventQueryResult(SourceStatus.AccessDenied, []));

        var summary = WatcherRun.Execute(Inputs(denied), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Null(_store.GetLastConditions());
        Assert.Equal(1, summary.SourcesDenied);
        Assert.Equal(0, summary.SourcesNa);
    }

    [Fact]
    public void Execute_BootHistoryEmptyButOk_RecordsNoConditionsRow_CountedAsNa()
    {
        var summary = WatcherRun.Execute(Inputs(new FakeEventSource()), _store, new FakeTimeProvider(Day.AddDays(1)));

        Assert.Null(_store.GetLastConditions());
        Assert.Equal(1, summary.SourcesNa);
    }

    [Fact]
    public void OnTimeout_PrintsTheStaticLineBeforeExitingWithOne()
    {
        var log = new List<string>();

        WatcherRun.OnTimeout(s => log.Add("write:" + s), code => log.Add("exit:" + code));

        Assert.Equal(["write:error=Timeout", "exit:1"], log);
    }

    [Fact]
    public void TryParseArgs_NoArgs_UsesDefaultDatabasePath()
    {
        Assert.True(WatcherRun.TryParseArgs([], out var path));
        Assert.Equal(DevPaths.DefaultDatabasePath, path);
    }

    [Fact]
    public void TryParseArgs_DbWithValue_UsesIt()
    {
        Assert.True(WatcherRun.TryParseArgs(["--db", "x.db"], out var path));
        Assert.Equal("x.db", path);
    }

    // ---- per-source status, completed flag, conditions tolerance (schema v3) ----

    private const string AppLogMarker = "Application Error";
    private const string SystemCrashMarker = "WER-SystemErrorReporting";

    private IReadOnlyDictionary<string, SourceStatus> Sources(DateTimeOffset at) => _store.GetRunSources(at).ToDictionary(s => s.Source, s => s.Status);

    [Fact]
    public void Execute_RecordsEveryReadSource_AndMarksTheRunCompletedLast()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);

        var sources = Sources(clock.GetUtcNow());
        Assert.Equal(RunSourceKeys.All.Order(StringComparer.Ordinal), sources.Keys.Order(StringComparer.Ordinal));
        Assert.All(sources.Values, s => Assert.Equal(SourceStatus.Ok, s));
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth());
    }

    [Fact]
    public void Execute_TheRunIsNotCompletedWhileSteps_AreStillRunning_SoAKillLeavesItInterrupted()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var seenDuringRun = (LastRunHealth?)null;
        IReadOnlyDictionary<string, SourceStatus>? sourcesDuringRun = null;
        var inputs = Inputs(power: () =>
        {
            seenDuringRun = _store.GetLastRunHealth(); // the power step is near the end; everything before it is already persisted
            sourcesDuringRun = Sources(clock.GetUtcNow());
            return ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced"));
        });

        WatcherRun.Execute(inputs, _store, clock);

        Assert.Equal(LastRunHealth.Interrupted, seenDuringRun);
        Assert.Contains(RunSourceKeys.BootHistory, sourcesDuringRun!.Keys);
        Assert.Contains(RunSourceKeys.OsInfo, sourcesDuringRun.Keys);
        Assert.DoesNotContain(RunSourceKeys.PowerState, sourcesDuringRun.Keys);
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth());
    }

    [Fact]
    public void Execute_BothCrashLogs_AreRecordedSeparately()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = TwoPairedBoots().On(AppLogMarker, new EventQueryResult(SourceStatus.AccessDenied, []));

        var summary = WatcherRun.Execute(Inputs(source), _store, clock);

        var sources = Sources(clock.GetUtcNow());
        Assert.Equal(SourceStatus.AccessDenied, sources[RunSourceKeys.EventsCrashApp]);
        Assert.Equal(SourceStatus.Ok, sources[RunSourceKeys.EventsCrashSystem]);
        Assert.Equal(0, summary.SourcesDenied); // the merged step is still Ok when one log was read: stdout is unchanged
    }

    [Fact]
    public void Execute_BothCrashLogsUnreadable_RecordsBothAndCountsOneDeniedStep()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = TwoPairedBoots()
            .On(AppLogMarker, new EventQueryResult(SourceStatus.AccessDenied, []))
            .On(SystemCrashMarker, new EventQueryResult(SourceStatus.LogMissing, []));

        var summary = WatcherRun.Execute(Inputs(source), _store, clock);

        var sources = Sources(clock.GetUtcNow());
        Assert.Equal(SourceStatus.AccessDenied, sources[RunSourceKeys.EventsCrashApp]);
        Assert.Equal(SourceStatus.LogMissing, sources[RunSourceKeys.EventsCrashSystem]);
        Assert.Equal(1, summary.SourcesDenied);
    }

    [Fact]
    public void Execute_ACrashReaderThatThrows_RecordsBothLogsNotAvailable_AndTheRunStillCompletes()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = TwoPairedBoots().Throw(AppLogMarker);

        WatcherRun.Execute(Inputs(source), _store, clock);

        var sources = Sources(clock.GetUtcNow());
        Assert.Equal(SourceStatus.NotAvailable, sources[RunSourceKeys.EventsCrashApp]);
        Assert.Equal(SourceStatus.NotAvailable, sources[RunSourceKeys.EventsCrashSystem]);
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth());
    }

    [Fact]
    public void Execute_DeniedBootHistory_IsRecordedAsASource_AndTheRunIsStillCompleted()
    {
        var clock = new FakeTimeProvider(Day);
        var denied = new FakeEventSource().On("[System[EventID=100]]", new EventQueryResult(SourceStatus.AccessDenied, []));

        WatcherRun.Execute(Inputs(denied), _store, clock);

        Assert.Equal(SourceStatus.AccessDenied, Sources(Day)[RunSourceKeys.BootHistory]);
        Assert.Equal(SourceStatus.AccessDenied, Sources(Day)[RunSourceKeys.Conditions]); // no boot to pair the conditions with
        Assert.Equal(LastRunHealth.BootLogDenied, _store.GetLastRunHealth());
    }

    [Fact]
    public void Execute_ASnapshotTheStoreRefuses_IsRecordedNotAvailable()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        WatcherRun.Execute(Inputs(), _store, clock);
        clock.Advance(TimeSpan.FromMinutes(10));
        // No startup items at all over a live snapshot: the store treats it as a failed read and writes nothing.
        var empty = new FakeRegistryReader()
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "CurrentBuildNumber", "26300")
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "UBR", 100)
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "DisplayVersion", "26H2")
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Cv, "EditionID", "Pro")
            .SetValue(RegistryHive.LocalMachine, RegistryView.Registry64, Uninstall + @"\FakeApp", "DisplayName", "Fake App");

        var second = WatcherRun.Execute(Inputs(registry: empty), _store, clock);

        Assert.Equal(SourceStatus.NotAvailable, Sources(clock.GetUtcNow())[RunSourceKeys.StartupItems]);
        Assert.Equal(SourceStatus.Ok, Sources(clock.GetUtcNow())[RunSourceKeys.InstalledApps]);
        Assert.Equal(1, second.Snapshots);
    }

    [Fact]
    public void SourceHistory_ShowsACrashLogUnreadableAcrossRuns()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = TwoPairedBoots().On(AppLogMarker, new EventQueryResult(SourceStatus.AccessDenied, []));
        for (var i = 0; i < 3; i++)
        {
            WatcherRun.Execute(Inputs(source), _store, clock);
            clock.Advance(TimeSpan.FromMinutes(1));
        }

        Assert.True(_store.GetSourceHistory(RunSourceKeys.EventsCrashApp, 5).NeverOk);
        Assert.Equal(3, _store.GetSourceHistory(RunSourceKeys.EventsCrashApp, 5).Runs);
        Assert.Equal(3, _store.GetSourceHistory(RunSourceKeys.EventsCrashSystem, 5).OkRuns);
    }

    [Theory]
    [InlineData(0, true)] // session start == the latest boot
    [InlineData(14 * 60, true)] // session started 14 min before the boot
    [InlineData(-14 * 60, true)] // ... or 14 min after
    [InlineData(16 * 60, false)]
    [InlineData(-16 * 60, false)]
    [InlineData(3 * 3600, false)] // a Fast Startup style gap of hours
    public void Execute_ConditionsRow_OnlyWhenTheBootMatchesTheSessionStartWithinTolerance(int offsetSeconds, bool recorded)
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var latestBoot = BootHistoryReader.Read(TwoPairedBoots()).Boots.Max(b => b.BootTimeUtc);
        var uptime = (long)(clock.GetUtcNow() - latestBoot).TotalSeconds + offsetSeconds;
        var inputs = Inputs() with { UptimeSeconds = () => uptime };

        var summary = WatcherRun.Execute(inputs, _store, clock);

        Assert.Equal(recorded, _store.GetLastConditions() is not null);
        Assert.Equal(recorded ? SourceStatus.Ok : SourceStatus.NotAvailable, Sources(clock.GetUtcNow())[RunSourceKeys.Conditions]);
        Assert.Equal(recorded ? 0 : 1, summary.SourcesNa);
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth());
    }

    [Fact]
    public void Execute_ConditionsSkippedForTheTolerance_CarriesAConstantDetail_OtherOutcomesDoNot()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var latestBoot = BootHistoryReader.Read(TwoPairedBoots()).Boots.Max(b => b.BootTimeUtc);
        var mismatched = (long)(clock.GetUtcNow() - latestBoot).TotalSeconds + 3 * 3600;
        WatcherRun.Execute(Inputs() with { UptimeSeconds = () => mismatched }, _store, clock);

        var row = _store.GetRunSources(clock.GetUtcNow()).Single(s => s.Source == RunSourceKeys.Conditions);
        Assert.Equal(SourceStatus.NotAvailable, row.Status);
        Assert.Equal("boot-session-mismatch", row.Detail);

        clock.Advance(TimeSpan.FromHours(1)); // a normal run: recorded, no detail
        WatcherRun.Execute(Inputs() with { UptimeSeconds = () => 14400 + 3600 }, _store, clock);
        Assert.Null(_store.GetRunSources(clock.GetUtcNow()).Single(s => s.Source == RunSourceKeys.Conditions).Detail);

        clock.Advance(TimeSpan.FromHours(1)); // update history unreadable: skipped for another reason, no detail
        var wuDenied = TwoPairedBoots().On("WindowsUpdateClient", new EventQueryResult(SourceStatus.AccessDenied, []));
        WatcherRun.Execute(Inputs(wuDenied) with { UptimeSeconds = () => 14400 + 7200 }, _store, clock);
        Assert.Null(_store.GetRunSources(clock.GetUtcNow()).Single(s => s.Source == RunSourceKeys.Conditions).Detail);
    }

    [Fact]
    public void Execute_AnImpossibleUptime_IsGuarded_ConditionsNotAvailable_RunStillCompletes()
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var summary = WatcherRun.Execute(Inputs() with { UptimeSeconds = () => long.MaxValue }, _store, clock); // now - uptime is out of DateTimeOffset's range

        var row = _store.GetRunSources(clock.GetUtcNow()).Single(s => s.Source == RunSourceKeys.Conditions);
        Assert.Equal(SourceStatus.NotAvailable, row.Status);
        Assert.Null(row.Detail);
        Assert.Equal(1, summary.SourcesNa);
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth());
    }

    private void Sql(string sql)
    {
        using var c = new SqliteConnection($"Data Source={Path.Combine(_dir, "m.db")};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    [Fact]
    public void Execute_CrashEventsThatCannotBePersisted_AreNotRecordedAsReadOk()
    {
        Sql("CREATE TRIGGER refuse_events BEFORE INSERT ON timeline_events BEGIN SELECT RAISE(ABORT, 'refused'); END;");
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = TwoPairedBoots().On(AppLogMarker, new EventQueryResult(SourceStatus.Ok,
            [new EventRecordData(1000, "Application Error", Day.AddHours(5), ["App.exe", "1.0", "c0000005", "mod.dll"])]));

        var summary = WatcherRun.Execute(Inputs(source), _store, clock);

        var sources = Sources(clock.GetUtcNow());
        Assert.Equal(SourceStatus.NotAvailable, sources[RunSourceKeys.EventsCrashApp]);
        Assert.Equal(SourceStatus.NotAvailable, sources[RunSourceKeys.EventsCrashSystem]);
        Assert.Equal(1, summary.SourcesNa);
        Assert.Empty(_store.GetTimelineEvents());
        Assert.Equal(LastRunHealth.Ok, _store.GetLastRunHealth()); // the other steps still finished, so the run completed
    }

    [Fact]
    public void Execute_AStoreFailureMidRun_EscapesAndLeavesTheRunUncompleted()
    {
        Sql("CREATE TRIGGER refuse_os BEFORE INSERT ON run_sources WHEN NEW.source = 'os-info' BEGIN SELECT RAISE(ABORT, 'refused'); END;");
        var clock = new FakeTimeProvider(Day.AddDays(1));

        Assert.Throws<SqliteException>(() => WatcherRun.Execute(Inputs(), _store, clock));

        Assert.Equal(LastRunHealth.Interrupted, _store.GetLastRunHealth());
        var sources = Sources(clock.GetUtcNow());
        Assert.Contains(RunSourceKeys.BootHistory, sources.Keys);
        Assert.DoesNotContain(RunSourceKeys.OsInfo, sources.Keys);
        Assert.DoesNotContain(RunSourceKeys.Conditions, sources.Keys);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing)]
    public void Execute_BootTypeQueryFailure_IsRecordedAsASource_BootsStayUnknown_StdoutShapeUnchanged(SourceStatus failure)
    {
        var clock = new FakeTimeProvider(Day.AddDays(1));
        var source = new FakeEventSource()
            .On("Kernel-Boot", new EventQueryResult(failure, []))
            .On("[System[EventID=100]]", new EventQueryResult(SourceStatus.Ok, [E100(Day.AddHours(8).AddMinutes(2)), E100(Day.AddHours(20).AddMinutes(2))]));

        var summary = WatcherRun.Execute(Inputs(source), _store, clock);

        Assert.Equal(failure, Sources(clock.GetUtcNow())[RunSourceKeys.BootTypeEvents]);
        Assert.All(_store.GetBoots(), b => Assert.Equal(BootType.Unknown, b.Type));
        // Recorded, not counted: the stdout line has the same fields and the same source numbers as before.
        Assert.Equal("boot-perf=Ok boots-read=2 boots-stored=2 boot-type-events=0 comparable=0 sources-ok=8 sources-denied=0 sources-na=0 events=0 snapshots=2", WatcherRun.Summary(summary));
    }

    [Fact]
    public void ConditionsBootTolerance_IsFifteenMinutes() => Assert.Equal(TimeSpan.FromMinutes(15), WatcherRun.ConditionsBootTolerance);

    [Theory]
    [InlineData("--db")]
    [InlineData("--bogus")]
    [InlineData("--db", "a.db", "extra")]
    public void TryParseArgs_Invalid_ReturnsFalse(params string[] args) =>
        Assert.False(WatcherRun.TryParseArgs(args, out _));
}

/// <summary>Routes a query to the first registered marker found in its XPath; anything else gets <see cref="Default"/> (Ok, no events).</summary>
internal sealed class FakeEventSource : IEventSource
{
    private readonly List<(string Marker, Func<EventQueryResult> Result)> _routes = [];

    public EventQueryResult Default { get; set; } = new(SourceStatus.Ok, []);

    public FakeEventSource On(string marker, EventQueryResult result)
    {
        _routes.Add((marker, () => result));
        return this;
    }

    public FakeEventSource Throw(string marker)
    {
        _routes.Add((marker, () => throw new InvalidOperationException("boom")));
        return this;
    }

    public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents) =>
        _routes.FirstOrDefault(r => xpath.Contains(r.Marker, StringComparison.Ordinal)).Result?.Invoke() ?? Default;
}

internal sealed class FakeDirectoryLister : IDirectoryLister
{
    public ReaderResult<IReadOnlyList<string>> Machine { get; init; } = ReaderResult<IReadOnlyList<string>>.Ok([]);
    public ReaderResult<IReadOnlyList<string>> User { get; init; } = ReaderResult<IReadOnlyList<string>>.Ok([]);

    public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) => machineWide ? Machine : User;
}
