using Revifox.WinGet;

namespace Revifox.App.Data;

public enum DataSource { Live, Fixture }

/// <summary>Which sample set a <c>--fixture=</c> launch shows. Fixture launches never touch the machine.</summary>
public enum FixtureScenario { Healthy, OneFinding, NotScanned, Partial, NoCatalog }

public enum WinGetStatus { Ok, NotInstalled, Failed, NotChecked }

public sealed record WinGetApp(string Id, string Name, string Version, string? AvailableVersion);

public sealed record WinGetModel(IReadOnlyList<WinGetApp> Apps, WinGetStatus Status);

/// <summary>The read-only WinGet inventory and search the Apps screen shows (installs and removals go through the V1 broker).</summary>
public interface IAppData
{
    DataSource Source { get; }
    Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct);
    Task<WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default);
}

public sealed class LiveAppData : IAppData
{
    private readonly object _gate = new();
    private WinGetModel _winGet = new([], WinGetStatus.NotChecked);
    private Task<WinGetModel>? _run;
    internal IWinGetProcessRunner? WinGetRunnerOverride { get; init; }

    public DataSource Source => DataSource.Live;

    /// <summary>Runs the read-only WinGet reader off the UI thread (one run at a time; callers during a run share it). Cancelling stops waiting, not the run.</summary>
    public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct)
    {
        Task<WinGetModel> run;
        lock (_gate)
            run = _run ??= Task.Run(async () =>
            {
                try
                {
                    var inventory = await new WinGetReader(WinGetRunnerOverride ?? new WinGetProcessRunner()).ReadAsync(CancellationToken.None).ConfigureAwait(false);
                    var model = new WinGetModel(
                        [.. inventory.Apps.Select(a => new WinGetApp(a.Id, a.Name, a.Version, a.AvailableVersion))],
                        inventory.Status switch { WinGetReadStatus.Ok => WinGetStatus.Ok, WinGetReadStatus.NotInstalled => WinGetStatus.NotInstalled, _ => WinGetStatus.Failed });
                    lock (_gate) _winGet = model;
                    return model;
                }
                finally { lock (_gate) _run = null; }
            });
        return run.WaitAsync(ct);
    }

    /// <summary>Read-only verified WinGet source search reconciled against the cached inventory.</summary>
    public Task<WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default)
    {
        WinGetModel current;
        lock (_gate) current = _winGet;
        IReadOnlyList<WinGetPackage>? installed = current.Status == WinGetStatus.Ok
            ? current.Apps.Select(a => new WinGetPackage(a.Id, a.Name, a.Version, a.AvailableVersion)).ToList()
            : null;
        return new WinGetDiscoveryClient(WinGetRunnerOverride ?? new WinGetProcessRunner()).SearchAsync(query, sourceName, installed, ct);
    }
}

/// <summary>Sample data for <c>--fixture=</c> launches and design checks.</summary>
public sealed class FixtureAppData(FixtureScenario scenario) : IAppData
{
    public FixtureScenario Scenario { get; } = scenario;
    public DataSource Source => DataSource.Fixture;

    private static readonly WinGetApp[] SampleApps =
    [
        new("Example.PhotoEditor", "Example Photo Editor", "4.2", "4.3"),
        new("Example.Notes", "Example Notes", "2.0", null),
        new("Example.VideoEncoder", "Example Video Encoder", "9.1", "9.2"),
        new("Example.Archiver", "Example Archiver", "1.7", null),
    ];

    public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) => Task.FromResult(new WinGetModel(SampleApps, WinGetStatus.Ok));

    public Task<WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default) =>
        Task.FromResult(new WinGetSearchResult(WinGetDiscoveryStatus.Ok, query, sourceName,
        [
            new("Example.PhotoEditor", "Example Photo Editor", "4.3", sourceName, "Example Software", WinGetInstallScope.Machine, WinGetPackageState.UpdateAvailable, "4.2", "4.3", null, true),
            new("Example.PhotoViewer", "Example Photo Viewer", "1.1", sourceName, "Example Software", WinGetInstallScope.User, WinGetPackageState.NotInstalled, null, null, null, true),
        ], ""));
}
