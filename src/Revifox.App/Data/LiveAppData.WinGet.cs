using Revifox.WinGet;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    private readonly object _winGetGate = new();
    private WinGetModel _winGet = new([], WinGetStatus.NotChecked);
    private Task<WinGetModel>? _winGetRun;
    internal IWinGetProcessRunner? WinGetRunnerOverride { get; init; }

    /// <summary>Fast and never blocks: the last result, or NotChecked until <see cref="RefreshWinGetAsync"/> has finished once.</summary>
    public WinGetModel LoadWinGet()
    {
        lock (_winGetGate) return _winGet;
    }

    /// <summary>Runs the read-only WinGet reader off the UI thread (one run at a time; callers during a run share it) and caches the result for the session. Cancelling stops waiting, not the run.</summary>
    public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct)
    {
        Task<WinGetModel> run;
        lock (_winGetGate)
            run = _winGetRun ??= Task.Run(async () =>
            {
                var inventory = await new WinGetReader(WinGetRunnerOverride ?? new WinGetProcessRunner()).ReadAsync(CancellationToken.None).ConfigureAwait(false);
                var model = new WinGetModel(
                    [.. inventory.Apps.Select(a => new WinGetApp(a.Id, a.Name, a.Version, a.AvailableVersion))],
                    inventory.Status switch { WinGetReadStatus.Ok => WinGetStatus.Ok, WinGetReadStatus.NotInstalled => WinGetStatus.NotInstalled, _ => WinGetStatus.Failed });
                lock (_winGetGate) { _winGet = model; _winGetRun = null; }
                return model;
            });
        return run.WaitAsync(ct);
    }

    /// <summary>Read-only verified WinGet source search reconciled against the cached local WinGet inventory.</summary>
    public Task<WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default)
    {
        var current = LoadWinGet();
        IReadOnlyList<WinGetPackage>? installed = current.Status == WinGetStatus.Ok
            ? current.Apps.Select(a => new WinGetPackage(a.Id, a.Name, a.Version, a.AvailableVersion)).ToList()
            : null;
        var client = new WinGetDiscoveryClient(WinGetRunnerOverride ?? new WinGetProcessRunner());
        return client.SearchAsync(query, sourceName, installed, ct);
    }

    /// <summary>Read-only exact WinGet package metadata inspection (<c>winget show --exact</c>).</summary>
    public Task<WinGetPackageDetailResult> InspectWinGetPackageAsync(string packageId, string sourceName = "winget", CancellationToken ct = default)
    {
        var current = LoadWinGet();
        IReadOnlyList<WinGetPackage>? installed = current.Status == WinGetStatus.Ok
            ? current.Apps.Select(a => new WinGetPackage(a.Id, a.Name, a.Version, a.AvailableVersion)).ToList()
            : null;
        var client = new WinGetDiscoveryClient(WinGetRunnerOverride ?? new WinGetProcessRunner());
        return client.InspectPackageAsync(packageId, sourceName, installed, ct);
    }

    /// <summary>is unavailable until an admitted provider can enforce exact action authorization.</summary>
    public Task<WinGetBatchResult> ExecuteWinGetBatchAsync(
        IReadOnlyList<WinGetAuthorizedBinding> items,
        IProgress<WinGetBatchProgress>? progress = null,
        CancellationToken ct = default) =>
        Task.FromResult(WinGetBatchResult.ProviderNotAdmitted(items));
}
