using System.ComponentModel;
using System.IO;
using System.Windows.Data;
using Revifox.App.Data;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.WinGet;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>One installed program: what it is, what Revifox advises, and what removing it would mean. Nothing here removes anything.</summary>
public sealed class InstalledAppRow : Observable
{
    public override string ToString() => $"{Name}. {AdviceText}";
    private bool _isOpen;

    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Publisher { get; init; }
    public required string Version { get; init; }
    public required string SourceText { get; init; }
    public required string ScopeText { get; init; }
    public required string UpdateText { get; init; }
    public required string AdviceText { get; init; }
    public required string ConnectedText { get; init; }
    public required string RemovalText { get; init; }
    /// <summary>Windows, a driver, security, accessibility or Edge: never suggested for removal.</summary>
    public required bool IsProtected { get; init; }
    public required bool HasAdvice { get; init; }

    public bool HasUpdate => UpdateText.Length > 0;
    public bool IsOpen { get => _isOpen; set => Set(ref _isOpen, value); }
    public string DetailsName => Strings.Get("ButtonDetails") + ": " + Name;
}

/// <summary>Everything the Installed page reads, so all of it is read on the worker.</summary>
public sealed record InstalledAppsRead(SoftwareInventoryAttributionReport Report, StartupModel Startup, WinGetModel WinGet);

public sealed class InstalledAppsViewModel : SlowReadViewModel<InstalledAppsRead>
{
    private List<InstalledAppRow> _rows = [];
    private ListCollectionView _view = new(new List<InstalledAppRow>());
    private string _search = "";
    private FilterChoice _show;

    public InstalledAppsViewModel(AppServices s) : base(s)
    {
        Filters = [new("", Strings.Get("AppsFilterAll")), new("Advice", Strings.Get("AppsFilterAdvice")), new("Protected", Strings.Get("AppsFilterProtected"))];
        _show = Filters[0];
        LibraryCommand = new RelayCommand(_ => { Services.PendingLibraryCategory = nameof(LibraryCategory.Apps); Services.Navigate("library"); });
    }

    public override string Key => "installed";
    public override string Title => Strings.Get("TabInstalled");
    public override SymbolRegular Symbol => SymbolRegular.Apps24;

    public IReadOnlyList<FilterChoice> Filters { get; }
    public RelayCommand LibraryCommand { get; }
    public IReadOnlyList<InstalledAppRow> Rows => _rows;
    public ListCollectionView View { get => _view; private set => Set(ref _view, value); }
    public string Search { get => _search; set { if (Set(ref _search, value ?? "")) View.Refresh(); } }
    public FilterChoice Show { get => _show; set { if (value is not null && Set(ref _show, value)) View.Refresh(); } }

    protected override InstalledAppsRead Read() => new(Services.Data.LoadSoftwareAttribution(), Services.Data.LoadStartup(), Services.Data.LoadWinGet());

    protected override void Apply(InstalledAppsRead read)
    {
        var report = read.Report;
        // The engine refuses to remove Edge; the advice must say the same.
        var edge = report.Packages.Where(p => p.DisplayName.Contains("Microsoft Edge", StringComparison.OrdinalIgnoreCase) || p.PackageId.StartsWith("Microsoft.MicrosoftEdge", StringComparison.OrdinalIgnoreCase)).Select(p => p.PackageId).ToHashSet(StringComparer.Ordinal);
        // The only measured evidence there is: what a startup entry cost at the last measured start.
        var costs = read.Startup.Rows.Where(r => r.CostSeconds > 0).GroupBy(r => r.Id, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().CostSeconds!.Value, StringComparer.Ordinal);
        double Cost(SoftwarePackageRecord p) => p.LinkedStartupEntries.Sum(e => costs.GetValueOrDefault(e.ComponentId));
        var evidence = report.Packages.Where(p => Cost(p) > 0).ToDictionary(p => p.PackageId, _ => new DebloatEvidenceContext(HasCredibleStartupImpact: true), StringComparer.Ordinal);
        var advice = IntelligentDebloatAdvisor.Evaluate(report, evidence, edge).Items.ToDictionary(i => i.PackageId, StringComparer.Ordinal);
        // A shared name proves nothing. An update is shown on a row only when WinGet reports this very installation (its ARP or MSIX id
        // ends in the same package id) at the same version; every other update stays on the Updates page under WinGet's own identity.
        string UpdateFor(SoftwarePackageRecord p) =>
            read.WinGet.Apps.FirstOrDefault(a => a.Id.Equals(p.PackageId, StringComparison.OrdinalIgnoreCase) || a.Id.EndsWith("\\" + p.PackageId, StringComparison.OrdinalIgnoreCase)) is { AvailableVersion: { } next } match
            && string.Equals(match.Version, p.Version, StringComparison.OrdinalIgnoreCase) ? Fmt.S("WinGetUpdateFormat", Fmt.Name(next)) : "";

        _rows = [.. report.Packages.OrderBy(p => p.DisplayName, StringComparer.CurrentCultureIgnoreCase).Select(p =>
        {
            var isProtected = p.Protection != SoftwareProtectionCategory.None || edge.Contains(p.PackageId);
            var item = advice[p.PackageId];
            var connected = p.LinkedStartupEntries.Select(c => Fmt.S("AppsLinkStartup", Fmt.Name(c.DisplayName)))
                .Concat(p.LinkedServices.Select(c => Fmt.S("AppsLinkService", Fmt.Name(c.DisplayName))))
                .Concat(p.LinkedScheduledTasks.Select(c => Fmt.S("AppsLinkTask", Fmt.Name(c.DisplayName)))).ToList();
            return new InstalledAppRow
            {
                Id = p.PackageId,
                Name = Fmt.Name(p.DisplayName),
                Publisher = p.Publisher is { Length: > 0 } publisher ? Fmt.Name(publisher) : Strings.Get("AppsUnknownPublisher"),
                Version = p.Version is { Length: > 0 } version ? Fmt.Name(version) : "",
                SourceText = Strings.Get("AppsKind_" + p.Kind),
                ScopeText = Strings.Get(ScopeKey(p)),
                UpdateText = UpdateFor(p),
                IsProtected = isProtected,
                HasAdvice = item.RecommendedAction != DebloatRecommendedAction.KeepApplication,
                AdviceText = isProtected ? Strings.Get("AppsProtected_" + (edge.Contains(p.PackageId) ? "Edge" : p.Protection.ToString()))
                    : item.RecommendedAction == DebloatRecommendedAction.DisableStartupBehavior ? Fmt.S("AppsAdvice_DisableStartup", Cost(p))
                    : Strings.Get(item.OrderedAlternatives.Contains(DebloatRecommendedAction.DisableStartupBehavior) ? "AppsAdvice_KeepStartup"
                        : item.OrderedAlternatives.Contains(DebloatRecommendedAction.ReduceBackgroundActivity) ? "AppsAdvice_KeepBackground" : "AppsAdvice_Keep"),
                ConnectedText = connected.Count > 0 ? string.Join("\n", connected) : Strings.Get("AppsNoLinks"),
                RemovalText = Strings.Get(isProtected ? "AppsRemovalProtected" : IsStoreApp(p) ? "AppsRemovalStore" : "AppsRemovalImplications"),
            };
        })];

        View = new ListCollectionView(_rows) { Filter = o => Matches((InstalledAppRow)o) };
        Status = string.Join(" ", new[]
        {
            report.AppsSourceStatus != SourceStatus.Ok ? Strings.Get("AppsReadFailed") : Fmt.S("AppsCountFormat", _rows.Count),
            Unread("AppsStore", report.StoreAppsStatus),
            Unread("AppsProvisioned", report.ProvisionedStatus),
        }.Where(line => line.Length > 0));
        Raise(nameof(Rows));
    }

    private static string Unread(string source, SourceStatus status) => status == SourceStatus.Ok ? ""
        : Strings.Get(status == SourceStatus.AccessDenied ? source + "Denied" : source + "Unknown");

    private static bool IsStoreApp(SoftwarePackageRecord p) => p.Kind is SoftwarePackageKind.AppXMsix or SoftwarePackageKind.ProvisionedAppX;

    private static string ScopeKey(SoftwarePackageRecord p) => !IsStoreApp(p) ? (p.IsMachineWide ? "AppsScopeEveryone" : "AppsScopeYou")
        : p.IsRegisteredForCurrentUser switch
        {
            false => "AppsScopeNewAccounts",
            null => "AppsScopeUnknown",
            true => p.IsProvisionedForFutureUsers ? "AppsScopeYouAndNew" : "AppsScopeYou",
        };

    private bool Matches(InstalledAppRow row) =>
        (Show.Key.Length == 0 || (Show.Key == "Advice" ? row.HasAdvice : row.IsProtected))
        && (Search.Trim() is not { Length: > 0 } text || row.Name.Contains(text, StringComparison.CurrentCultureIgnoreCase) || row.Publisher.Contains(text, StringComparison.CurrentCultureIgnoreCase));
}

/// <summary>One package found in the official WinGet source.</summary>
public sealed class FoundAppRow : Observable
{
    private string _details = "";

    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Summary { get; init; }
    public required string StateText { get; init; }
    public RelayCommand? DetailsCommand { get; set; }
    public string Details { get => _details; set { if (Set(ref _details, value)) Raise(nameof(HasDetails)); } }
    public bool HasDetails => Details.Length > 0;
    public string DetailsName => Strings.Get("ButtonDetails") + ": " + Name;
}

/// <summary>Read-only search of the official WinGet source. Revifox installs nothing.</summary>
public sealed class FindAppsViewModel : ScreenViewModel
{
    private string _query = "", _status = "";
    private bool _busy;
    private IReadOnlyList<FoundAppRow> _results = [];
    private CancellationTokenSource? _cts;

    public FindAppsViewModel(AppServices s) : base(s)
    {
        SearchCommand = new RelayCommand(_ => _ = SearchAsync(), _ => !Busy && Query.Trim().Length > 1);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => Busy);
    }

    public override string Key => "find";
    public override string Title => Strings.Get("TabFindApps");
    public override SymbolRegular Symbol => SymbolRegular.Search24;
    public override void Refresh() { }

    public RelayCommand SearchCommand { get; }
    public RelayCommand CancelCommand { get; }
    public string Query { get => _query; set { if (Set(ref _query, value ?? "")) SearchCommand.Changed(); } }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) { SearchCommand.Changed(); CancelCommand.Changed(); } } }
    public IReadOnlyList<FoundAppRow> Results { get => _results; private set => Set(ref _results, value); }

    public async Task SearchAsync()
    {
        var query = Query.Trim();
        if (Busy || query.Length < 2) return;
        using var cts = _cts = new CancellationTokenSource();
        Busy = true;
        Results = [];
        Status = Strings.Get("FindSearching");
        try
        {
            var found = await Services.Data.SearchWinGetAsync(query, ct: cts.Token);
            Results = [.. found.Packages.Select(Row)];
            Status = found.Status != WinGetDiscoveryStatus.Ok ? Strings.Get("FindState_" + found.Status)
                : found.Packages.Count == 0 ? Strings.Get("FindState_PackageNotFound")
                : Fmt.S("FindCountFormat", found.Packages.Count);
        }
        catch (OperationCanceledException) { Status = Strings.Get("FindCancelled"); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or Win32Exception or UnauthorizedAccessException) { Status = Strings.Get("FindState_Failed"); }
        finally { Busy = false; _cts = null; }
    }

    private FoundAppRow Row(WinGetDiscoveredPackage p)
    {
        var row = new FoundAppRow
        {
            Id = p.Id,
            Name = Fmt.Name(p.Name),
            Summary = Fmt.S("FindSummaryFormat", Fmt.Name(p.Id), Fmt.Name(p.Version), Fmt.Name(p.SourceName)),
            StateText = Strings.Get("FindPackage_" + p.State),
        };
        row.DetailsCommand = new RelayCommand(_ => _ = InspectAsync(row));
        return row;
    }

    public async Task InspectAsync(FoundAppRow row)
    {
        row.Details = Strings.Get("FindSearching");
        try
        {
            var result = await Services.Data.InspectWinGetPackageAsync(row.Id);
            row.Details = result.Package is { } p
                ? string.Join("\n",
                    Fmt.S("FindPublisherFormat", p.Publisher is { Length: > 0 } publisher ? Fmt.Name(publisher) : Strings.Get("AppsUnknownPublisher")),
                    Strings.Get("FindScope_" + p.Scope),
                    Strings.Get(p.SourceVerified ? "FindSourceVerified" : "FindSourceUnverified"))
                : Strings.Get("FindState_" + result.Status);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or Win32Exception or UnauthorizedAccessException or OperationCanceledException) { row.Details = Strings.Get("FindState_Failed"); }
    }

    public override void Dispose()
    {
        _cts?.Cancel();
        base.Dispose();
    }
}

public sealed record WinGetRowModel(string Name, string Version, string? Update)
{
    public override string ToString() => AutomationName;
    public bool HasUpdate => Update is not null;
    public string AutomationName => Update is null ? $"{Name}, {Version}" : $"{Name}, {Version}. {Update}";
}

/// <summary>Which installed apps WinGet says have a newer version. Read-only: Revifox updates nothing.</summary>
public sealed class AppUpdatesViewModel : ScreenViewModel
{
    public const int PageSize = 25;

    private WinGetModel _winGet = new([], WinGetStatus.NotChecked);
    private bool _busy, _asked;
    private int _visible = PageSize;
    private CancellationTokenSource? _cts;

    public AppUpdatesViewModel(AppServices s) : base(s)
    {
        CheckNowCommand = new RelayCommand(_ => _ = CheckNowAsync(), _ => !Busy);
        ShowMoreCommand = new RelayCommand(_ => { _visible += PageSize; Build(); }, _ => CanShowMore);
    }

    public override string Key => "updates";
    public override string Title => Strings.Get("TabUpdates");
    public override SymbolRegular Symbol => SymbolRegular.ArrowSync24;

    public RelayCommand CheckNowCommand { get; }
    public RelayCommand ShowMoreCommand { get; }
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) CheckNowCommand.Changed(); } }
    public string Text { get; private set; } = "";
    public IReadOnlyList<WinGetRowModel> Rows { get; private set; } = [];
    public bool HasRows => Rows.Count > 0;
    public bool CanShowMore => _winGet.Apps.Count > _visible;
    public string ShownText => _winGet.Apps.Count > PageSize ? Fmt.S("WinGetShownFormat", Math.Min(_visible, _winGet.Apps.Count), _winGet.Apps.Count) : "";
    public bool HasShownText => ShownText.Length > 0;

    public override void Refresh()
    {
        if (!Busy) { _winGet = Services.Data.LoadWinGet(); Build(); }
    }

    public async Task CheckNowAsync()
    {
        if (Busy) return;
        _cts?.Dispose();
        var cts = _cts = new CancellationTokenSource();
        Busy = true;
        _asked = true;
        try { _winGet = await Services.Data.RefreshWinGetAsync(cts.Token); }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or Win32Exception or UnauthorizedAccessException) { _winGet = new WinGetModel([], WinGetStatus.Failed); }
        finally { Busy = false; }
        _visible = PageSize;
        Build();
    }

    private void Build()
    {
        var updates = _winGet.Apps.Count(a => a.AvailableVersion is not null);
        Text = _winGet.Status switch
        {
            WinGetStatus.Ok => _winGet.Apps.Count == 0 ? Strings.Get("WinGetState_OkEmpty") : Fmt.S("WinGetSummaryFormat", _winGet.Apps.Count, updates),
            WinGetStatus.NotChecked when _asked => Strings.Get("WinGetState_NotCheckedAfterTry"),
            var other => Strings.Get("WinGetState_" + other),
        };
        Rows = _winGet.Status == WinGetStatus.Ok
            ? [.. _winGet.Apps.OrderBy(a => a.AvailableVersion is null).Take(_visible).Select(a => new WinGetRowModel(Fmt.Name(a.Name), a.Version, a.AvailableVersion is { } v ? Fmt.S("WinGetUpdateFormat", v) : null))]
            : [];
        foreach (var name in new[] { nameof(Text), nameof(Rows), nameof(HasRows), nameof(CanShowMore), nameof(ShownText), nameof(HasShownText) }) Raise(name);
        ShowMoreCommand.Changed();
    }

    public override void Dispose()
    {
        _cts?.Cancel();
        base.Dispose();
    }
}
