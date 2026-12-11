using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Media;
using Revifox.App.Data;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>A page whose data is slow to read: read once, off the UI thread, again only when asked. Sample data is immediate.</summary>
public abstract class SlowReadViewModel<T> : ScreenViewModel where T : class
{
    private bool _busy, _loaded;
    private string _status = "";
    private int _generation;

    protected SlowReadViewModel(AppServices s) : base(s) => ReloadCommand = new RelayCommand(_ => Reload(), _ => !Busy);

    public RelayCommand ReloadCommand { get; }
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) ReloadCommand.Changed(); } }
    public string Status { get => _status; protected set => Set(ref _status, value); }

    /// <summary>Runs on a worker thread for real data.</summary>
    protected abstract T Read();
    protected abstract void Apply(T data);

    public override void Refresh() { if (!_loaded && !Busy) Reload(); }

    private void Reload()
    {
        if (Services.Data.Source == DataSource.Fixture) { Apply(Read()); _loaded = true; }
        else _ = LoadAsync();
    }

    public async Task LoadAsync()
    {
        var generation = ++_generation;
        Busy = true;
        Status = Strings.Get("ReadingNow");
        T? data = null;
        try { data = await Task.Run(Read); }
        catch (Exception ex) when (ex is not OperationCanceledException) { } // any reader failure is one honest "could not be read"
        if (generation != _generation) return; // a newer read, or the page was closed
        Busy = false;
        if (data is null) { Status = Strings.Get("ReadFailed"); return; }
        _loaded = true;
        Status = "";
        Apply(data);
    }

    public override void Dispose()
    {
        _generation++;
        base.Dispose();
    }
}

/// <summary>A sentence in the interface language, a name or version as the PC reports it, or both. The reported part always reads left to right.</summary>
public sealed record InfoLine(string Text, string Value = "")
{
    public override string ToString() => string.Join(", ", new[] { Text, Value }.Where(x => x.Length > 0));
    public bool HasText => Text.Length > 0;
    public bool HasValue => Value.Length > 0;
}

public sealed record InfoSection(string Title, IReadOnlyList<InfoLine> Lines, string Source)
{
    public override string ToString() => Title;
}

internal static class HardwareText
{
    private const double Gib = 1024d * 1024 * 1024;

    public static IReadOnlyList<InfoLine> Gpus(HardwareModel m) => m.Gpus.Count == 0
        ? [new(Strings.Get("HardwareNotRead"))]
        : [.. HardwareGraphicsAdvisor.ClassifyAdapters(m.Gpus).Select(g => new InfoLine(
            Strings.Get("GpuRole_" + g.Role) + (g.Raw.DedicatedVideoMemoryBytes is { } bytes and > 0 ? ", " + Fmt.S("GpuMemoryFormat", Fmt.Num(bytes / Gib, "0.#")) : ""),
            g.Raw.Description + (g.Raw.DriverVersion is { Length: > 0 } driver ? $" ({driver})" : "")))];

    public static string Power(HardwareModel m) => Strings.Get(m.Power.OnAc switch { true => "PowerMains", false => "PowerBattery", null => "PowerUnknown" });
}

/// <summary>What the graphics hardware is, and why no running game or frame capture is shown. Read-only.</summary>
public sealed class GamingSessionViewModel(AppServices services) : SlowReadViewModel<HardwareModel>(services)
{
    public override string Key => "gaming-session";
    public override string Title => Strings.Get("TabGamingSession");
    public override SymbolRegular Symbol => SymbolRegular.Games24;

    public IReadOnlyList<InfoLine> Gpus { get; private set; } = [];
    public string Advice { get; private set; } = "";
    public string Power { get; private set; } = "";
    public string CaptureState { get; } = Strings.Get("Capture_" + PresentMonAdmissionPolicy.Evaluate(null, "x64").Status);

    protected override HardwareModel Read() => Services.Data.LoadHardware();

    protected override void Apply(HardwareModel m)
    {
        Gpus = HardwareText.Gpus(m);
        Power = HardwareText.Power(m);
        // Feasibility only: it names no game and promises no gain.
        var evaluation = Services.Data.EvaluatePerGameGraphics("", m.Gpus, m.Power, m.OsBuild);
        Advice = Strings.Get(m.Gpus.Count == 0 ? "GpuAdviceUnknown" : !evaluation.IsHybridSystem ? "GpuAdviceSingle" : evaluation.OnBatteryPower ? "GpuAdviceBattery" : "GpuAdviceHybrid");
        Raise(nameof(Gpus)); Raise(nameof(Power)); Raise(nameof(Advice));
    }
}

/// <summary>Gaming settings that apply to every game are ordinary catalog changes: they are chosen in the Library and applied from Home.</summary>
public sealed class GamingGlobalViewModel : ScreenViewModel
{
    public GamingGlobalViewModel(AppServices s) : base(s) =>
        OpenLibraryCommand = new RelayCommand(_ => { Services.PendingLibraryCategory = nameof(LibraryCategory.Gaming); Services.Navigate("library"); });

    public override string Key => "gaming-global";
    public override string Title => Strings.Get("TabGamingGlobal");
    public override SymbolRegular Symbol => SymbolRegular.Settings24;

    public RelayCommand OpenLibraryCommand { get; }
    public IReadOnlyList<string> Changes { get; private set; } = [];
    public IReadOnlyList<string> Never { get; } = [.. GamingOptimizationPlanner.AlwaysRejectedUnsafeRecipes.Select(r => Strings.Get("Never_" + r.Replace('-', '_')))];

    public override void Refresh()
    {
        Changes = [.. Services.Data.LoadReview().Options.Where(o => o.Category == FixCategory.Gaming).Select(o => Fmt.Name(o.Title))];
        Raise(nameof(Changes));
    }
}

public sealed record GameProfilesRead(IReadOnlyList<GameLibraryEntry> Games, PowerState Power);

public sealed record GameProfileRow(string Name, IReadOnlyList<string> Lines)
{
    public override string ToString() => Name;
}

/// <summary>What the planner would resolve for each known game. Display only: nothing is written per game yet.</summary>
public sealed class GamingProfilesViewModel(AppServices services) : SlowReadViewModel<GameProfilesRead>(services)
{
    public override string Key => "gaming-profiles";
    public override string Title => Strings.Get("TabGamingProfiles");
    public override SymbolRegular Symbol => SymbolRegular.Games24;

    public IReadOnlyList<GameProfileRow> Games { get; private set; } = [];
    public bool NoGames => Games.Count == 0;

    protected override GameProfilesRead Read()
    {
        var games = Services.Data.LoadGames();
        return new(games, games.Count == 0 ? new PowerState(null, null, null, null) : Services.Data.LoadHardware().Power);
    }

    protected override void Apply(GameProfilesRead data)
    {
        Games = [.. data.Games.Select(game =>
        {
            var plan = Services.Data.ResolveGameOptimizationPlan(game, new GlobalGamingPreferences(), null, data.Power);
            return new GameProfileRow(Fmt.Name(game.DisplayName),
            [
                Strings.Get(plan.EffectiveDisableBackgroundCapture ? "PlanCaptureOff" : "PlanCaptureKeep"),
                Strings.Get("PlanGpu_" + (plan.EffectiveGpuPreference?.ToString() ?? "None")),
                Strings.Get("Bottleneck_" + plan.Bottleneck),
            ]);
        })];
        Raise(nameof(Games)); Raise(nameof(NoGames));
    }
}

/// <summary>One capture, evaluated by the real frame evaluator. An inconclusive capture shows why and no frame rate.</summary>
public sealed record CaptureView(string Label, string Quality, IReadOnlyList<string> Lines, Geometry? Graph, string GraphScale, string GraphName)
{
    public override string ToString() => $"{Label}. {Quality}";
    public bool HasGraph => Graph is not null;
}

public sealed class GamingBenchmarksViewModel(AppServices services) : ScreenViewModel(services)
{
    public const double GraphWidth = 600, GraphHeight = 120;

    public override string Key => "gaming-benchmarks";
    public override string Title => Strings.Get("TabGamingBenchmarks");
    public override SymbolRegular Symbol => SymbolRegular.TopSpeed24;

    public IReadOnlyList<CaptureView> Captures { get; private set; } = [];
    public bool NoCaptures => Captures.Count == 0;
    public string CaptureState { get; } = Strings.Get("Capture_" + PresentMonAdmissionPolicy.Evaluate(null, "x64").Status);

    public override void Refresh()
    {
        var captures = Services.Data.LoadGameCaptures();
        // One scale for every graph, so "before" and "after" can be compared by eye.
        var top = Math.Max(1, captures.SelectMany(c => c.Samples).Select(s => s.FrameTimeMs).DefaultIfEmpty(1).Max());
        Captures = [.. captures.Select(c => View(c, top))];
        Raise(nameof(Captures)); Raise(nameof(NoCaptures));
    }

    private CaptureView View(GameCapture capture, double top)
    {
        var report = FrameMetricsEvaluator.Evaluate(capture.Label, capture.ObservedAtUtc, PresentMonAdmissionPolicy.PinnedVersion, capture.Samples);
        var lines = new List<string> { Fmt.S("CaptureDurationFormat", Fmt.Num(report.CaptureDurationSeconds, "0")) };
        Add(lines, "SeriesPresented", report.Presented);
        Add(lines, "SeriesDisplayed", report.Displayed);

        var graph = report.Quality == CaptureQualityStatus.Valid ? FrameTimes(capture.Samples, top) : null;
        var scale = Fmt.S("GraphScaleFormat", Fmt.Num(top, "0.#"));
        return new CaptureView(Strings.Get(capture.Label), Strings.Get("CaptureQuality_" + report.Quality), lines, graph, scale, Strings.Get(capture.Label) + ". " + scale);
    }

    private static Geometry FrameTimes(IReadOnlyList<PresentMonFrameSample> samples, double top)
    {
        var step = Math.Max(1, samples.Count / (int)GraphWidth);
        var points = new List<Point>();
        // Each point is the slowest frame of its slice, so a short stutter is never averaged away.
        for (var i = 0; i < samples.Count; i += step)
            points.Add(new Point(GraphWidth * i / samples.Count, GraphHeight - GraphHeight * samples.Skip(i).Take(step).Max(s => s.FrameTimeMs) / top));
        // Two zero-length figures pin the corners, so stretching the path keeps zero at the bottom and the shared top at the top.
        static PathFigure Pin(double x, double y) => new(new Point(x, y), [new LineSegment(new Point(x, y), true)], false);
        var geometry = new PathGeometry([Pin(0, 0), Pin(GraphWidth, GraphHeight), new PathFigure(points[0], [new PolyLineSegment(points.Skip(1), true)], false)]);
        geometry.Freeze();
        return geometry;
    }

    private static void Add(List<string> lines, string nameKey, FrameSeriesSummary? s)
    {
        if (s is null) return;
        lines.Add(Fmt.S("SeriesFpsFormat", Strings.Get(nameKey), Fmt.Num(s.MeanFps, "0.#"), Fmt.Num(s.OnePercentLowFps, "0.#")));
        lines.Add(Fmt.S("SeriesPercentilesFormat", Fmt.Num(s.P50Ms, "0.##"), Fmt.Num(s.P95Ms, "0.##"), Fmt.Num(s.P99Ms, "0.##")));
        lines.Add(Fmt.S("SeriesFramesFormat", s.ValidFrameCount, s.DroppedFrameCount, s.GeneratedFrameCount));
    }
}

/// <summary>Read-only hardware facts with their source, for Diagnostics.</summary>
public sealed record HardwareRead(HardwareModel Hardware, IReadOnlyList<SystemFact> Facts);

public sealed class HardwareViewModel : SlowReadViewModel<HardwareRead>
{
    public HardwareViewModel(AppServices s) : base(s) => OpenFindingsCommand = new RelayCommand(_ => Services.Navigate("findings"));

    public override string Key => "hardware";
    public override string Title => Strings.Get("TabHardware");
    public override SymbolRegular Symbol => SymbolRegular.Desktop24;

    public RelayCommand OpenFindingsCommand { get; }
    public IReadOnlyList<InfoSection> Sections { get; private set; } = [];
    public string ReadAt { get; private set; } = "";

    protected override HardwareRead Read() => new(Services.Data.LoadHardware(), Services.Data.LoadSystemFacts());

    protected override void Apply(HardwareRead data)
    {
        var (m, facts) = data;
        InfoSection Section(string key, IEnumerable<InfoLine> lines, string source) =>
            new(Strings.Get(key), lines.ToList() is { Count: > 0 } l ? l : [new(Strings.Get("HardwareNotRead"))], Fmt.S("SourceFormat", source));
        Sections =
        [
            Section("HardwarePc", facts.Select(f => new InfoLine(Strings.Get(f.LabelKey), f.Value)), "Windows"),
            Section("HardwareGraphics", HardwareText.Gpus(m), "WMI"),
            Section("HardwareStorage", m.Drives.Select(d => new InfoLine(
                Strings.Get(d.DeviceReportedHealthy switch { true => "DriveHealthy", false => "DriveUnhealthy", null => "DriveHealthUnknown" }),
                $"{d.Id} {d.Media} {d.Bus} {d.SizeBytes / (1024d * 1024 * 1024):0} GB")), "WMI"),
            Section("HardwareNetwork", m.Network.Where(n => n.IsUp).Select(n => new InfoLine(Fmt.S("NetworkLineFormat",
                n.LinkSpeedBitsPerSecond is { } speed and > 0 ? Fmt.Num(speed / 1_000_000d, "0") : "?", n.DnsServerCount), n.InterfaceType)), "Windows IP Helper"),
            Section("HardwareFirmware", new[] { m.Board, m.Firmware }.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => new InfoLine("", v!)), "WMI"),
            Section("HardwarePower", [new(HardwareText.Power(m))], "Windows"),
        ];
        ReadAt = Fmt.S("HardwareReadAtFormat", m.ObservedAtUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture));
        Raise(nameof(Sections)); Raise(nameof(ReadAt));
    }
}

/// <summary>The local benchmarks. Each runs only when asked, can be cancelled, and is kept in History.</summary>
public sealed class BenchmarksViewModel : ScreenViewModel
{
    private bool _busy;
    private string _status = "";
    private BenchmarkRunResult? _last;
    private CancellationTokenSource? _cts;

    public BenchmarksViewModel(AppServices s) : base(s)
    {
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => Busy);
        RunComputeCommand = new RelayCommand(_ => _ = StartAsync(BenchmarkDomain.Compute), _ => CanStart);
        RunMemoryCommand = new RelayCommand(_ => _ = StartAsync(BenchmarkDomain.Memory), _ => CanStart);
        RunStorageCommand = new RelayCommand(_ => _ = StartAsync(BenchmarkDomain.Storage), _ => CanStart && Services.Data is LiveAppData);
        RunRenderCommand = new RelayCommand(_ => _ = StartAsync(BenchmarkDomain.Responsiveness), _ => CanStart && Services.Data is LiveAppData);
        HistoryCommand = new RelayCommand(_ => Services.Navigate("results"));
    }

    public override string Key => "benchmarks";
    public override string Title => Strings.Get("TabBenchmarks");
    public override SymbolRegular Symbol => SymbolRegular.TopSpeed24;
    public override void Refresh() { }

    public RelayCommand CancelCommand { get; }
    public RelayCommand RunComputeCommand { get; }
    public RelayCommand RunMemoryCommand { get; }
    public RelayCommand RunStorageCommand { get; }
    public RelayCommand RunRenderCommand { get; }
    public RelayCommand HistoryCommand { get; }
    public bool CanRun => Services.Data.Source == DataSource.Live;
    public bool SampleOnly => !CanRun;
    private bool CanStart => CanRun && !Busy;
    public bool Busy
    {
        get => _busy;
        private set
        {
            if (!Set(ref _busy, value)) return;
            foreach (var command in new[] { CancelCommand, RunComputeCommand, RunMemoryCommand, RunStorageCommand, RunRenderCommand }) command.Changed();
        }
    }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public BenchmarkRunResult? LastResult { get => _last; private set { if (Set(ref _last, value)) Raise(nameof(Detail)); } }
    /// <summary>The spread of a finished run: a single number without it would hide the noise.</summary>
    public string Detail => LastResult is { Status: BenchmarkRunStatus.Completed } r
        ? Fmt.S("BenchmarkDetailFormat", r.Samples.Count, Fmt.Num(r.P95Value), Fmt.Name(r.Unit), Fmt.Num(r.CoefficientOfVariation * 100, "0.#"))
        : "";

    public Task<BenchmarkRunResult> RunComputeBenchmarkAsync(int workIterations = 256, int sampleCount = 5, CancellationToken ct = default) =>
        RunAsync(token => Services.Data.RunComputeBenchmarkAsync(workIterations, sampleCount, ct: token), ct);

    private async Task StartAsync(BenchmarkDomain domain)
    {
        try
        {
            switch (domain)
            {
                case BenchmarkDomain.Memory:
                    await RunAsync(token => Services.Data.RunMemoryBenchmarkAsync(ct: token), default);
                    break;
                case BenchmarkDomain.Storage when Services.Data is LiveAppData storage:
                    await RunAsync(storage.RunStorageBenchmarkAsync, default);
                    break;
                case BenchmarkDomain.Responsiveness when Services.Data is LiveAppData render && Application.Current is { } app:
                    await RunAsync(token => render.RunWpfRenderBenchmarkAsync(app.Dispatcher, token), default);
                    break;
                case BenchmarkDomain.Compute:
                    await RunComputeBenchmarkAsync();
                    break;
            }
        }
        catch (OperationCanceledException) { Status = Strings.Get("BenchmarkCanceled"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Data.Common.DbException)
        {
            Status = Strings.Get("BenchmarkFailed");
        }
    }

    private async Task<BenchmarkRunResult> RunAsync(Func<CancellationToken, Task<BenchmarkRunResult>> run, CancellationToken ct)
    {
        if (Busy) throw new InvalidOperationException("Another benchmark is running.");
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _cts = cancellation;
        Busy = true;
        Status = Strings.Get("BenchmarkRunning");
        LastResult = null;
        try
        {
            var result = await run(cancellation.Token);
            LastResult = result;
            var value = result.Domain == BenchmarkDomain.Responsiveness ? result.P95Value : result.MedianValue;
            Status = result.Status == BenchmarkRunStatus.Completed ? Fmt.S("BenchmarkCompleted", Fmt.Num(value), result.Unit) : result.Reason;
            return result;
        }
        finally
        {
            _cts = null;
            Busy = false;
        }
    }

    public override void Dispose()
    {
        _cts?.Cancel();
        base.Dispose();
    }
}
