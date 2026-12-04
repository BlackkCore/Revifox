using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Timeline;

public class TimelineViewModelTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    private static RunRecord Run(SourceStatus status) => new(T0, status, 0, 0);

    private static BootRecord Boot(int dayOffset, BootType type, int? totalMs) =>
        new(T0.AddDays(dayOffset), type, totalMs, null, null, null);

    private static BootRecord Cold(int dayOffset, int totalMs) => Boot(dayOffset, BootType.Cold, totalMs);

    private static TimelineViewModel Load(FakeReader reader)
    {
        var vm = new TimelineViewModel(reader);
        vm.Load();
        return vm;
    }

    private static FakeReader Ok(params BootRecord[] boots) =>
        new() { LastRun = Run(SourceStatus.Ok), Boots = boots };

    [Fact]
    public void Load_NoRun_StateNoWatcherRunYet()
    {
        var vm = Load(new FakeReader());
        Assert.Equal(TimelineState.NoWatcherRunYet, vm.State);
    }

    [Fact]
    public void Load_LastRunAccessDenied_NoBoots_StateNeedsAdminRun()
    {
        var vm = Load(new FakeReader { LastRun = Run(SourceStatus.AccessDenied) });
        Assert.Equal(TimelineState.NeedsAdminRun, vm.State);
        Assert.Empty(vm.Points);
    }

    [Fact]
    public void Load_LastRunAccessDenied_ButBootsAlreadyStored_NotNeedsAdminRun()
    {
        var reader = new FakeReader
        {
            LastRun = Run(SourceStatus.AccessDenied),
            Boots = [Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)],
        };
        var vm = Load(reader);
        Assert.Equal(TimelineState.Ready, vm.State);
        Assert.Equal(3, vm.Points.Count);

        reader.Boots = [Boot(0, BootType.Unknown, null)];
        vm.Load();
        Assert.Equal(TimelineState.NotEnoughData, vm.State);
    }

    [Theory]
    [InlineData(SourceStatus.LogMissing)]
    [InlineData(SourceStatus.NotAvailable)]
    public void Load_LastRunLogUnavailable_NoBoots_StateLogUnavailable(SourceStatus status)
    {
        var vm = Load(new FakeReader { LastRun = Run(status) });
        Assert.Equal(TimelineState.LogUnavailable, vm.State);
        Assert.Equal(LastRunHealth.BootLogUnavailable, vm.LastRunHealth);
    }

    [Fact]
    public void Load_LastRunLogMissing_OnlyUnknownBootsStored_NotEnoughData_WithUnavailableHealth()
    {
        var vm = Load(new FakeReader { LastRun = Run(SourceStatus.LogMissing), Boots = [Boot(0, BootType.Unknown, null)] });
        Assert.Equal(TimelineState.NotEnoughData, vm.State);
        Assert.Equal(LastRunHealth.BootLogUnavailable, vm.LastRunHealth);
    }

    [Fact]
    public void Load_DeniedRun_WithComparableBoots_IsReadyAndStillReportsDeniedHealth()
    {
        var vm = Load(new FakeReader { LastRun = Run(SourceStatus.AccessDenied), Boots = [Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)] });
        Assert.Equal(TimelineState.Ready, vm.State);
        Assert.Equal(LastRunHealth.BootLogDenied, vm.LastRunHealth);
    }

    [Fact]
    public void Load_DeniedRun_OnlyUnknownBoots_NotEnoughData_WithDeniedHealth()
    {
        var vm = Load(new FakeReader { LastRun = Run(SourceStatus.AccessDenied), Boots = [Boot(0, BootType.Unknown, null)] });
        Assert.Equal(TimelineState.NotEnoughData, vm.State);
        Assert.Equal(LastRunHealth.BootLogDenied, vm.LastRunHealth);
    }

    [Fact]
    public void Load_LastRunHealth_NoRunAndOk()
    {
        Assert.Equal(LastRunHealth.NoRun, Load(new FakeReader()).LastRunHealth);
        Assert.Equal(LastRunHealth.Ok, Load(Ok(Cold(0, 30000))).LastRunHealth);
    }

    private static TimelineEvent Update(int dayOffset, int minutes, string title) =>
        new(T0.AddDays(dayOffset).AddMinutes(minutes), TimelineEventKind.WindowsUpdateInstalled, title, null);

    [Fact]
    public void Load_BootRightAfterRelevantUpdate_IsExcluded_ButAfterDefenderUpdate_IsKept()
    {
        var reader = Ok(Cold(0, 30000), Cold(1, 40000), Cold(2, 50000));
        reader.Events =
        [
            Update(1, -30, "Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5099999)"),
            Update(2, -30, "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.1.1.0)"),
        ];
        var vm = Load(reader);
        Assert.Equal([30.0, 50.0], vm.Points.Select(p => p.Seconds));
    }

    [Fact]
    public void Load_Events_NewestFirst_CappedAtMaxListedEvents()
    {
        var reader = Ok(Cold(0, 30000));
        reader.Events = [.. Enumerable.Range(0, TimelineViewModel.MaxListedEvents + 5).Select(i => new TimelineEvent(T0.AddHours(i), TimelineEventKind.AppCrash, "App " + i, null))];
        var vm = Load(reader);
        Assert.Equal(50, TimelineViewModel.MaxListedEvents);
        Assert.Equal(TimelineViewModel.MaxListedEvents, vm.Events.Count);
        Assert.Equal("App " + (TimelineViewModel.MaxListedEvents + 4), vm.Events[0].Title);
        Assert.Equal(vm.Events.OrderByDescending(e => e.TimeUtc).ToList(), vm.Events);
    }

    [Fact]
    public void Load_Events_AreLoadedEvenWhenNoChartIsShown()
    {
        var reader = new FakeReader { LastRun = Run(SourceStatus.Ok), Events = [new TimelineEvent(T0, TimelineEventKind.BlueScreen, "Crash", null)] };
        var vm = Load(reader);
        Assert.Equal(TimelineState.NotEnoughData, vm.State);
        Assert.Single(vm.Events);
    }

    [Fact]
    public void Load_NoComparableBoots_StateNotEnoughData()
    {
        var vm = Load(Ok(Boot(0, BootType.Unknown, 30000), Boot(1, BootType.Unknown, null)));
        Assert.Equal(TimelineState.NotEnoughData, vm.State);
        Assert.Empty(vm.Points);
        Assert.Null(vm.MedianSeconds);
    }

    [Fact]
    public void Load_TwoComparableBoots_MedianIsPreliminary()
    {
        var vm = Load(Ok(Cold(0, 30000), Cold(1, 40000)));
        Assert.Equal(TimelineState.Ready, vm.State);
        Assert.Equal(35, vm.MedianSeconds);
        Assert.True(vm.MedianIsPreliminary);
    }

    [Fact]
    public void Load_ThreeComparableBoots_MedianConfirmed()
    {
        var vm = Load(Ok(Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)));
        Assert.Equal(TimelineState.Ready, vm.State);
        Assert.Equal(40, vm.MedianSeconds);
        Assert.False(vm.MedianIsPreliminary);
    }

    [Fact]
    public void Load_UnknownBoots_ExcludedFromPoints()
    {
        var vm = Load(Ok(
            Cold(0, 30000), Cold(1, 40000), Cold(2, 50000),
            Boot(3, BootType.Unknown, 20000), Boot(4, BootType.FastStartup, 10000)));
        Assert.Equal(3, vm.Points.Count);
    }

    [Fact]
    public void Load_Points_AscendingByTime_WithSeconds()
    {
        var vm = Load(Ok(Cold(2, 50000), Cold(0, 30000), Cold(1, 40000)));
        Assert.Equal([30.0, 40.0, 50.0], vm.Points.Select(p => p.Seconds));
        Assert.Equal(vm.Points.OrderBy(p => p.LocalTime).ToList(), vm.Points);
    }

    [Fact]
    public void Load_PointTime_IsLocalTimeOfUtcBoot()
    {
        var utc = new DateTimeOffset(2026, 7, 15, 23, 30, 0, TimeSpan.Zero);
        var vm = Load(Ok(new BootRecord(utc, BootType.Cold, 30000, null, null, null)));
        var expected = TimeZoneInfo.ConvertTime(utc, TimeZoneInfo.Local).DateTime;
        Assert.Equal(expected, vm.Points[0].LocalTime);
        Assert.NotEqual(DateTimeKind.Utc, vm.Points[0].LocalTime.Kind);
    }

    [Fact]
    public void Load_Twice_ReplacesState()
    {
        var reader = Ok(Cold(0, 30000), Cold(1, 40000), Cold(2, 50000));
        var vm = Load(reader);
        Assert.Equal(TimelineState.Ready, vm.State);

        reader.Boots = [];
        vm.Load();

        Assert.Equal(TimelineState.NotEnoughData, vm.State);
        Assert.Empty(vm.Points);
        Assert.Null(vm.MedianSeconds);
        Assert.False(vm.MedianIsPreliminary);
    }

    [Fact]
    public void Load_RaisesPropertyChanged_ForState()
    {
        var reader = Ok(Cold(0, 30000));
        var vm = new TimelineViewModel(reader);
        var raised = new List<string?>();
        vm.PropertyChanged += (_, e) => raised.Add(e.PropertyName);

        vm.Load();

        Assert.Contains(nameof(TimelineViewModel.State), raised);
        Assert.Contains(nameof(TimelineViewModel.Points), raised);
        Assert.Contains(nameof(TimelineViewModel.MedianSeconds), raised);
        Assert.Contains(nameof(TimelineViewModel.MedianIsPreliminary), raised);
    }

    [Fact]
    public void Load_StateUnchanged_DoesNotRaiseStateChanged()
    {
        var vm = Load(new FakeReader());
        var raised = new List<string?>();
        vm.PropertyChanged += (_, e) => raised.Add(e.PropertyName);

        vm.Load();

        Assert.DoesNotContain(nameof(TimelineViewModel.State), raised);
    }

    [Theory]
    [InlineData(false, SourceStatus.Ok)]
    [InlineData(true, SourceStatus.AccessDenied)]
    [InlineData(true, SourceStatus.LogMissing)]
    public void Load_NotReady_MedianIsNull(bool hasRun, SourceStatus status)
    {
        var vm = Load(new FakeReader { LastRun = hasRun ? Run(status) : null });
        Assert.NotEqual(TimelineState.Ready, vm.State);
        Assert.Null(vm.MedianSeconds);
        Assert.False(vm.MedianIsPreliminary);
    }
}
