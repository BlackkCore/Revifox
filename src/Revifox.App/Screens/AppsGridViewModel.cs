using System.Collections.ObjectModel;
using System.IO;
using System.Text.Json;
using System.Windows.Input;
using System.Windows.Media;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Engine.Windows.V1;
using Revifox.WinGet;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class AppCardItem : Observable
{
    private bool _isSelected;
    private bool _isInstalled;
    private bool _hasUpdate;
    private string _installedVersion = "";
    private string _latestVersion = "";
    private bool _isWorking;
    private string _statusText = "";

    public AppCardItem(string id, string name, string category, string iconText, string badgeColorHex, bool isCurated)
    {
        Id = id;
        Name = name;
        Category = category;
        IconText = iconText;
        IsCurated = isCurated;
        BadgeBrush = ParseBrush(badgeColorHex);
        IconImage = AppIconResolver.Resolve(id, name);
    }

    public string Id { get; }
    public string Name { get; }
    public string Category { get; }
    public string IconText { get; }
    public bool IsCurated { get; }
    public Brush BadgeBrush { get; }
    public ImageSource? IconImage { get; }
    public bool HasIconImage => IconImage is not null;

    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public bool IsInstalled { get => _isInstalled; set { if (Set(ref _isInstalled, value)) Raise(nameof(VersionSummary)); } }
    public bool HasUpdate { get => _hasUpdate; set { if (Set(ref _hasUpdate, value)) Raise(nameof(VersionSummary)); } }
    public string InstalledVersion { get => _installedVersion; set { if (Set(ref _installedVersion, value)) Raise(nameof(VersionSummary)); } }
    public string LatestVersion { get => _latestVersion; set { if (Set(ref _latestVersion, value)) Raise(nameof(VersionSummary)); } }
    public bool IsWorking { get => _isWorking; set => Set(ref _isWorking, value); }
    public string StatusText { get => _statusText; set { if (Set(ref _statusText, value)) Raise(nameof(HasStatusText)); } }
    public bool HasStatusText => !string.IsNullOrWhiteSpace(StatusText);

    public string VersionSummary
    {
        get
        {
            if (HasUpdate && !string.IsNullOrWhiteSpace(InstalledVersion) && !string.IsNullOrWhiteSpace(LatestVersion))
                return $"v{InstalledVersion} → v{LatestVersion}";
            if (IsInstalled && !string.IsNullOrWhiteSpace(InstalledVersion))
                return $"v{InstalledVersion}";
            if (!string.IsNullOrWhiteSpace(LatestVersion))
                return $"v{LatestVersion}";
            return Id;
        }
    }

    public override string ToString() => Name;
    public string InstallAccessibleName => $"{Strings.Get("AppsBtnInstall")} {Name}";
    public string UpdateAccessibleName => $"{Strings.Get("AppsBtnUpdate")} {Name}";
    public string UninstallAccessibleName => $"{Strings.Get("AppsBtnUninstall")} {Name}";

    private static Brush ParseBrush(string hex)
    {
        try
        {
            var c = (Color)ColorConverter.ConvertFromString(hex);
            var b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }
        catch
        {
            var b = new SolidColorBrush(Color.FromRgb(0x3B, 0x4A, 0x56));
            b.Freeze();
            return b;
        }
    }
}

public sealed class CategoryFilterItem : Observable
{
    private bool _isActive;
    public CategoryFilterItem(string key, string label, bool isActive = false)
    {
        Key = key;
        Label = label;
        _isActive = isActive;
    }
    public string Key { get; }
    public string Label { get; }
    public bool IsActive { get => _isActive; set => Set(ref _isActive, value); }
    public override string ToString() => Label;
}

public sealed class AppxItemRow : Observable
{
    private bool _isSelected;
    private bool _isInstalled;
    private bool _isProvisioned;
    private bool _isWorking;
    private string _statusText = "";
    private string? _fallbackStoreUri;
    private ImageSource? _iconImage;
    private readonly Action _onSelectionChanged;

    public AppxItemRow(AppxRemovalEntry entry, Action onSelectionChanged)
    {
        Entry = entry;
        _onSelectionChanged = onSelectionChanged;
    }

    public AppxRemovalEntry Entry { get; }
    public string Id => Entry.Id;
    public string DisplayName => Entry.DisplayName;
    public string Description => Entry.Description;
    public string? DependencyWarning => Entry.DependencyWarning;
    public bool HasDependencyWarning => !string.IsNullOrWhiteSpace(Entry.DependencyWarning);
    public bool HasInstallSource => Entry.HasInstallSource;
    public bool NoInstallSource => !Entry.HasInstallSource;
    public string? FallbackStoreUri
    {
        get => _fallbackStoreUri;
        set { if (Set(ref _fallbackStoreUri, value)) Raise(nameof(CanOpenStoreFallback)); }
    }
    public bool CanOpenStoreFallback => !string.IsNullOrWhiteSpace(FallbackStoreUri) && !IsInstalled;
    public string OpenStoreAccessibleName => $"{Strings.Get("AppxOpenStoreBtn")} {DisplayName}";

    public ImageSource? IconImage { get => _iconImage; set { if (Set(ref _iconImage, value)) Raise(nameof(HasIconImage)); } }
    public bool HasIconImage => IconImage is not null;

    public bool IsSelected
    {
        get => _isSelected;
        set { if (Set(ref _isSelected, value)) _onSelectionChanged(); }
    }

    public bool IsInstalled
    {
        get => _isInstalled;
        set
        {
            if (Set(ref _isInstalled, value))
            {
                if (value) FallbackStoreUri = null;
                Raise(nameof(IsPresent));
                Raise(nameof(StateBadge));
                Raise(nameof(CanOpenStoreFallback));
            }
        }
    }

    public bool IsProvisioned
    {
        get => _isProvisioned;
        set { if (Set(ref _isProvisioned, value)) { Raise(nameof(IsPresent)); Raise(nameof(StateBadge)); } }
    }

    public bool IsPresent => IsInstalled || IsProvisioned;
    public string StateBadge => IsInstalled
        ? Strings.Get("AppsBadgeInstalled")
        : IsProvisioned
            ? Strings.Get("AppxBadgeProvisioned")
            : Strings.Get("AppxBadgeNotInstalled");

    public bool IsWorking { get => _isWorking; set => Set(ref _isWorking, value); }
    public string StatusText { get => _statusText; set { if (Set(ref _statusText, value)) Raise(nameof(HasStatusText)); } }
    public bool HasStatusText => !string.IsNullOrWhiteSpace(StatusText);
    public override string ToString() => DisplayName;
}

public sealed record AppxCategorySection(AppxRemovalCategory Category, string Title, ObservableCollection<AppxItemRow> Items)
{
    public override string ToString() => Title;
}

/// <summary>
/// Tab 3 — Apps:
/// WinUtil-style visual application card grid with 6 category filters, WinGet search,
/// installed &amp; updatable apps unified in the same grid, and automatic user/machine dual-context execution.
/// </summary>
public sealed class AppsGridViewModel : ScreenViewModel
{
    public static readonly IReadOnlyList<string> ApprovedCategories =
        ["All", "Browsers", "Gaming", "Communications", "Development", "Multimedia", "Utilities"];

    private readonly Dictionary<string, AppCardItem> _cardsById = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<AppCardItem> _orderedCards = [];
    private readonly List<AppxItemRow> _allAppxItems = [];
    private bool _loadedOnce;
    private bool _appxLoadedOnce;
    private bool _isAppxView;
    private string _selectedCategory = "All";
    private string _searchQuery = "";
    private bool _showInstalledOnly;
    private bool _isLoading;
    private bool _isQueueRunning;
    private bool _stopAfterCurrent;
    private string _bannerMessage = "";
    private int _updatesAvailableCount;
    private bool _isAppxBusy;
    private int _appxProgressPercent;
    private string _appxStatusMessage = "";

    public AppsGridViewModel(AppServices services) : base(services)
    {
        CategoryFilters =
        [
            new("All", Strings.Get("AppsCatAll"), isActive: true),
            new("Browsers", Strings.Get("AppsCatBrowsers")),
            new("Gaming", Strings.Get("AppsCatGaming")),
            new("Communications", Strings.Get("AppsCatCommunications")),
            new("Development", Strings.Get("AppsCatDevelopment")),
            new("Multimedia", Strings.Get("AppsCatMultimedia")),
            new("Utilities", Strings.Get("AppsCatUtilities")),
        ];

        SwitchToWinGetViewCommand = new RelayCommand(_ => IsAppxView = false);
        SwitchToAppxViewCommand = new RelayCommand(_ =>
        {
            IsAppxView = true;
            if (!_appxLoadedOnce) { _appxLoadedOnce = true; _ = RefreshAppxAsync(); }
        });

        SelectCategoryCommand = new RelayCommand(p => SelectedCategory = p as string ?? "All");
        SearchWinGetCommand = new RelayCommand(_ => _ = SearchWinGetAsync(), _ => !IsLoading);
        RefreshInventoryCommand = new RelayCommand(_ => _ = LoadInstalledInventoryAsync(), _ => !IsLoading && !IsQueueRunning);
        InstallSelectedCommand = new RelayCommand(_ => _ = RunBatchAsync(DualContextAction.Install), _ => !IsQueueRunning);
        UninstallSelectedCommand = new RelayCommand(_ => _ = RunBatchAsync(DualContextAction.Uninstall), _ => !IsQueueRunning);
        UpgradeAllCommand = new RelayCommand(_ => _ = UpgradeAllAsync(), _ => !IsQueueRunning && UpdatesAvailableCount > 0);
        StopAfterCurrentCommand = new RelayCommand(_ => { _stopAfterCurrent = true; BannerMessage = Strings.Get("AppsStoppingAfterCurrent"); }, _ => IsQueueRunning);
        InstallOneCommand = new RelayCommand(p => { if (p is AppCardItem card) _ = RunSingleAsync(card, DualContextAction.Install); }, _ => !IsQueueRunning);
        UpdateOneCommand = new RelayCommand(p => { if (p is AppCardItem card) _ = RunSingleAsync(card, DualContextAction.Update); }, _ => !IsQueueRunning);
        UninstallOneCommand = new RelayCommand(p => { if (p is AppCardItem card) _ = RunSingleAsync(card, DualContextAction.Uninstall); }, _ => !IsQueueRunning);

        RefreshAppxCommand = new RelayCommand(_ => _ = RefreshAppxAsync(), _ => !IsAppxBusy);
        SelectAllAppxCommand = new RelayCommand(_ => SetAllAppxSelected(true), _ => !IsAppxBusy);
        ClearAppxSelectionCommand = new RelayCommand(_ => SetAllAppxSelected(false), _ => !IsAppxBusy && SelectedAppxCount > 0);
        RemoveSelectedAppxCommand = new RelayCommand(_ => _ = RunAppxBatchAsync(install: false), _ => !IsAppxBusy && SelectedAppxCount > 0);
        InstallSelectedAppxCommand = new RelayCommand(_ => _ = RunAppxBatchAsync(install: true), _ => !IsAppxBusy && SelectedInstallableAppxCount > 0);
        OpenAppxStoreCommand = new RelayCommand(p => { if (p is AppxItemRow row) OpenAppxStore(row); }, p => !IsAppxBusy && p is AppxItemRow { CanOpenStoreFallback: true });

        LoadCuratedCatalog();
        BuildAppxCatalog();
        RebuildFilteredGrid();

        Services.V1.GetSelectedAppIds = () =>
            _orderedCards.Where(c => c.IsSelected || c.IsInstalled).Select(c => c.Id).ToList();
    }

    public override string Key => "apps";
    public override string Title => Strings.Get("NavApps");
    public override SymbolRegular Symbol => SymbolRegular.Apps24;

    public IReadOnlyList<CategoryFilterItem> CategoryFilters { get; }
    public ObservableCollection<AppCardItem> VisibleCards { get; } = [];
    public ObservableCollection<AppxCategorySection> AppxSections { get; } = [];

    public ICommand SwitchToWinGetViewCommand { get; }
    public ICommand SwitchToAppxViewCommand { get; }
    public ICommand SelectCategoryCommand { get; }
    public ICommand SearchWinGetCommand { get; }
    public ICommand RefreshInventoryCommand { get; }
    public ICommand InstallSelectedCommand { get; }
    public ICommand UninstallSelectedCommand { get; }
    public ICommand UpgradeAllCommand { get; }
    public ICommand StopAfterCurrentCommand { get; }
    public ICommand InstallOneCommand { get; }
    public ICommand UpdateOneCommand { get; }
    public ICommand UninstallOneCommand { get; }
    public ICommand RefreshAppxCommand { get; }
    public ICommand SelectAllAppxCommand { get; }
    public ICommand ClearAppxSelectionCommand { get; }
    public ICommand RemoveSelectedAppxCommand { get; }
    public ICommand InstallSelectedAppxCommand { get; }
    public ICommand OpenAppxStoreCommand { get; }

    /// <summary>Opens a verified official ms-windows-store:// URI. Overridable by tests; blocked in fixture runs.</summary>
    public Func<string, bool>? OpenStoreUri { get; set; }

    public bool IsAppxView
    {
        get => _isAppxView;
        set
        {
            if (Set(ref _isAppxView, value))
            {
                Raise(nameof(IsWinGetView));
            }
        }
    }
    public bool IsWinGetView => !IsAppxView;

    public string SelectedCategory
    {
        get => _selectedCategory;
        set
        {
            if (Set(ref _selectedCategory, value))
            {
                foreach (var f in CategoryFilters)
                    f.IsActive = string.Equals(f.Key, value, StringComparison.OrdinalIgnoreCase);
                RebuildFilteredGrid();
            }
        }
    }

    public int SelectedAppxCount => _allAppxItems.Count(i => i.IsSelected);
    public int SelectedInstallableAppxCount => _allAppxItems.Count(i => i.IsSelected && i.HasInstallSource);
    public string AppxSelectionSummary => Strings.Format("ScanSelectionCountFormat", SelectedAppxCount, _allAppxItems.Count);
    public bool IsAppxBusy { get => _isAppxBusy; private set { if (Set(ref _isAppxBusy, value)) UpdateAppxCommands(); } }
    public int AppxProgressPercent { get => _appxProgressPercent; private set => Set(ref _appxProgressPercent, value); }
    public string AppxStatusMessage { get => _appxStatusMessage; private set { if (Set(ref _appxStatusMessage, value)) Raise(nameof(HasAppxStatusMessage)); } }
    public bool HasAppxStatusMessage => !string.IsNullOrWhiteSpace(AppxStatusMessage);

    public string SearchQuery
    {
        get => _searchQuery;
        set { if (Set(ref _searchQuery, value)) RebuildFilteredGrid(); }
    }

    public bool ShowInstalledOnly
    {
        get => _showInstalledOnly;
        set { if (Set(ref _showInstalledOnly, value)) RebuildFilteredGrid(); }
    }

    public bool IsLoading { get => _isLoading; private set { if (Set(ref _isLoading, value)) UpdateCommands(); } }
    public bool IsQueueRunning { get => _isQueueRunning; private set { if (Set(ref _isQueueRunning, value)) UpdateCommands(); } }
    public string BannerMessage { get => _bannerMessage; private set { if (Set(ref _bannerMessage, value)) Raise(nameof(HasBannerMessage)); } }
    public bool HasBannerMessage => !string.IsNullOrWhiteSpace(BannerMessage);
    public int UpdatesAvailableCount { get => _updatesAvailableCount; private set { if (Set(ref _updatesAvailableCount, value)) UpdateCommands(); } }
    public string UpgradeAllLabel => UpdatesAvailableCount > 0 ? Strings.Format("AppsUpgradeAllCount", UpdatesAvailableCount) : Strings.Get("AppsUpgradeAll");

    public override void Refresh()
    {
        if (!_loadedOnce)
        {
            _loadedOnce = true;
            _ = LoadInstalledInventoryAsync();
        }
    }

    private void LoadCuratedCatalog()
    {
        try
        {
            using var stream = typeof(AppsGridViewModel).Assembly.GetManifestResourceStream("apps.json");
            if (stream is null) return;
            using var doc = JsonDocument.Parse(stream);
            if (!doc.RootElement.TryGetProperty("apps", out var arr)) return;

            foreach (var el in arr.EnumerateArray())
            {
                var id = el.GetProperty("id").GetString() ?? "";
                var name = el.GetProperty("name").GetString() ?? id;
                var cat = el.TryGetProperty("category", out var c) ? (c.GetString() ?? "Utilities") : "Utilities";
                var icon = el.TryGetProperty("icon", out var ic) ? (ic.GetString() ?? FallbackGlyph(name)) : FallbackGlyph(name);
                var color = el.TryGetProperty("color", out var col) ? (col.GetString() ?? "#3B4A56") : "#3B4A56";
                if (string.IsNullOrWhiteSpace(id)) continue;

                var card = new AppCardItem(id, name, cat, icon, color, isCurated: true);
                _cardsById[id] = card;
                _orderedCards.Add(card);
            }
        }
        catch { }
    }

    public async Task LoadInstalledInventoryAsync(bool preserveBanner = false)
    {
        if (IsLoading) return;
        IsLoading = true;
        if (!preserveBanner)
            BannerMessage = Strings.Get("AppsLoadingInventory");
        try
        {
            var inv = await Services.Data.RefreshWinGetAsync(CancellationToken.None);
            if (inv.Status != Data.WinGetStatus.Ok)
            {
                if (!preserveBanner)
                    BannerMessage = Strings.Get("AppsWinGetUnavailable");
                return;
            }

            foreach (var card in _orderedCards)
            {
                card.IsInstalled = false;
                card.HasUpdate = false;
                card.InstalledVersion = "";
            }

            foreach (var app in inv.Apps)
            {
                if (string.IsNullOrWhiteSpace(app.Id)) continue;
                if (!_cardsById.TryGetValue(app.Id, out var card))
                {
                    card = new AppCardItem(app.Id, string.IsNullOrWhiteSpace(app.Name) ? app.Id : app.Name,
                        "Utilities", "PKG", "#2D3B45", isCurated: false);
                    _cardsById[app.Id] = card;
                    _orderedCards.Add(card);
                }
                card.IsInstalled = true;
                card.InstalledVersion = app.Version ?? "";
                if (!string.IsNullOrWhiteSpace(app.AvailableVersion) && !string.Equals(app.AvailableVersion, app.Version, StringComparison.OrdinalIgnoreCase))
                {
                    card.HasUpdate = true;
                    card.LatestVersion = app.AvailableVersion;
                }
                else
                {
                    card.HasUpdate = false;
                    if (!string.IsNullOrWhiteSpace(app.Version)) card.LatestVersion = app.Version;
                }
            }

            UpdatesAvailableCount = _orderedCards.Count(c => c.HasUpdate);
            Raise(nameof(UpgradeAllLabel));
            RebuildFilteredGrid();
            if (!preserveBanner)
                BannerMessage = Strings.Format("AppsInventoryReady", _orderedCards.Count(c => c.IsInstalled), UpdatesAvailableCount);
        }
        catch (Exception ex)
        {
            if (!preserveBanner)
                BannerMessage = ex.Message;
        }
        finally
        {
            IsLoading = false;
        }
    }

    public async Task SearchWinGetAsync()
    {
        var q = _searchQuery.Trim();
        if (string.IsNullOrWhiteSpace(q))
        {
            RebuildFilteredGrid();
            return;
        }

        IsLoading = true;
        BannerMessage = Strings.Format("AppsSearchingWinGet", q);
        try
        {
            var search = await Services.Data.SearchWinGetAsync(q, "winget", CancellationToken.None);
            if (search.Status == WinGetDiscoveryStatus.Ok)
            {
                var added = 0;
                foreach (var pkg in search.Packages)
                {
                    if (string.IsNullOrWhiteSpace(pkg.Id)) continue;
                    if (!_cardsById.TryGetValue(pkg.Id, out var card))
                    {
                        // U-03: default fallback icon for WinGet search results without bundled icons
                        card = new AppCardItem(pkg.Id, string.IsNullOrWhiteSpace(pkg.Name) ? pkg.Id : pkg.Name,
                            "Utilities", "PKG", "#2D3B45", isCurated: false)
                        {
                            LatestVersion = pkg.Version ?? "",
                        };
                        _cardsById[pkg.Id] = card;
                        _orderedCards.Add(card);
                        added++;
                    }
                    else if (string.IsNullOrWhiteSpace(card.LatestVersion) && !string.IsNullOrWhiteSpace(pkg.Version))
                    {
                        card.LatestVersion = pkg.Version;
                    }
                }
                RebuildFilteredGrid();
                BannerMessage = Strings.Format("AppsSearchDone", search.Packages.Count, added);
            }
            else
            {
                BannerMessage = string.IsNullOrWhiteSpace(search.Message) ? Strings.Get("AppsWinGetUnavailable") : search.Message;
            }
        }
        catch (Exception ex)
        {
            BannerMessage = ex.Message;
        }
        finally
        {
            IsLoading = false;
        }
    }

    private async Task RunSingleAsync(AppCardItem card, DualContextAction action)
    {
        if (IsQueueRunning) return;
        using var op = Services.V1.TryBeginOperation(); // installs and removals share the one-change-at-a-time gate with every other screen
        if (op is null) { BannerMessage = Strings.Get("OperationInProgress"); return; }
        IsQueueRunning = true;
        _stopAfterCurrent = false;
        try
        {
            await ExecuteCardAsync(card, action);
            await LoadInstalledInventoryAsync();
        }
        finally
        {
            IsQueueRunning = false;
        }
    }

    private async Task RunBatchAsync(DualContextAction action)
    {
        var selected = _orderedCards.Where(c => c.IsSelected).ToList();
        if (selected.Count == 0)
        {
            BannerMessage = Strings.Get("AppsNoneSelected");
            return;
        }

        using var op = Services.V1.TryBeginOperation(); // installs and removals share the one-change-at-a-time gate with every other screen
        if (op is null) { BannerMessage = Strings.Get("OperationInProgress"); return; }
        IsQueueRunning = true;
        _stopAfterCurrent = false;
        int ok = 0, fail = 0;
        try
        {
            for (var i = 0; i < selected.Count; i++)
            {
                if (_stopAfterCurrent) break;
                var card = selected[i];
                BannerMessage = Strings.Format("AppsBatchProgress", i + 1, selected.Count, card.Name);
                var succeeded = await ExecuteCardAsync(card, action);
                if (succeeded) { ok++; card.IsSelected = false; } else fail++;
            }
            BannerMessage = Strings.Format("AppsBatchComplete", ok, fail);
            await LoadInstalledInventoryAsync(preserveBanner: true);
        }
        catch (Exception ex)
        {
            BannerMessage = ex.Message;
        }
        finally
        {
            IsQueueRunning = false;
            _stopAfterCurrent = false;
        }
    }

    private async Task UpgradeAllAsync()
    {
        var updatable = _orderedCards.Where(c => c.HasUpdate).ToList();
        if (updatable.Count == 0) return;

        using var op = Services.V1.TryBeginOperation(); // installs and removals share the one-change-at-a-time gate with every other screen
        if (op is null) { BannerMessage = Strings.Get("OperationInProgress"); return; }
        IsQueueRunning = true;
        _stopAfterCurrent = false;
        int ok = 0, fail = 0;
        try
        {
            for (var i = 0; i < updatable.Count; i++)
            {
                if (_stopAfterCurrent) break;
                var card = updatable[i];
                BannerMessage = Strings.Format("AppsBatchProgress", i + 1, updatable.Count, card.Name);
                var succeeded = await ExecuteCardAsync(card, DualContextAction.Update);
                if (succeeded) ok++; else fail++;
            }
            BannerMessage = Strings.Format("AppsBatchComplete", ok, fail);
            await LoadInstalledInventoryAsync(preserveBanner: true);
        }
        catch (Exception ex)
        {
            BannerMessage = ex.Message;
        }
        finally
        {
            IsQueueRunning = false;
            _stopAfterCurrent = false;
        }
    }

    private async Task<bool> ExecuteCardAsync(AppCardItem card, DualContextAction action)
    {
        card.IsWorking = true;
        card.StatusText = action switch
        {
            DualContextAction.Install => Strings.Get("AppsStatusInstalling"),
            DualContextAction.Update => Strings.Get("AppsStatusUpdating"),
            _ => Strings.Get("AppsStatusUninstalling"),
        };

        try
        {
            if (Services.V1.IsSimulated)
            {
                await Task.Delay(200);
                card.IsInstalled = action != DualContextAction.Uninstall;
                card.HasUpdate = false;
                card.StatusText = Strings.Get("AppsStatusDone");
                return true;
            }

            var res = await Services.V1.WinGetBroker.ExecuteAsync(action, card.Id, CancellationToken.None);
            // "Ok" means the package is now in the state the user asked for; res.Detail says exactly what happened (already installed, no update, not installed...).
            var ok = res.Outcome is BulkOutcome.Succeeded or BulkOutcome.RebootRequired
                || (res.Outcome == BulkOutcome.AlreadyInstalled && action == DualContextAction.Install)
                || (res.Outcome == BulkOutcome.NoUpdateAvailable && action == DualContextAction.Update)
                || (res.Outcome == BulkOutcome.PackageNotFound && action == DualContextAction.Uninstall);
            card.StatusText = res.Detail;
            if (ok)
            {
                if (action == DualContextAction.Uninstall)
                {
                    card.IsInstalled = false;
                    card.HasUpdate = false;
                }
                else
                {
                    card.IsInstalled = true;
                    card.HasUpdate = false;
                }
            }
            return ok;
        }
        catch (Exception ex)
        {
            card.StatusText = ex.Message;
            return false;
        }
        finally
        {
            card.IsWorking = false;
        }
    }

    private void RebuildFilteredGrid()
    {
        var q = _searchQuery.Trim();
        VisibleCards.Clear();
        foreach (var card in _orderedCards)
        {
            if (_showInstalledOnly && !card.IsInstalled) continue;
            if (!string.Equals(_selectedCategory, "All", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(card.Category, _selectedCategory, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.IsNullOrEmpty(q)
                && !card.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                && !card.Id.Contains(q, StringComparison.OrdinalIgnoreCase))
                continue;
            VisibleCards.Add(card);
        }
    }

    private void UpdateCommands()
    {
        Raise(nameof(UpgradeAllLabel));
        ((RelayCommand)SearchWinGetCommand).Changed();
        ((RelayCommand)RefreshInventoryCommand).Changed();
        ((RelayCommand)InstallSelectedCommand).Changed();
        ((RelayCommand)UninstallSelectedCommand).Changed();
        ((RelayCommand)UpgradeAllCommand).Changed();
        ((RelayCommand)StopAfterCurrentCommand).Changed();
        ((RelayCommand)InstallOneCommand).Changed();
        ((RelayCommand)UpdateOneCommand).Changed();
        ((RelayCommand)UninstallOneCommand).Changed();
    }

    private void BuildAppxCatalog()
    {
        _allAppxItems.Clear();
        AppxSections.Clear();

        var groups = new (AppxRemovalCategory Cat, string Key)[]
        {
            (AppxRemovalCategory.MicrosoftApps, "AppxCatMicrosoftApps"),
            (AppxRemovalCategory.MicrosoftEcosystem, "AppxCatMicrosoftEcosystem"),
            (AppxRemovalCategory.UtilitiesProductivity, "AppxCatUtilitiesProductivity"),
            (AppxRemovalCategory.BingWebServices, "AppxCatBingWebServices"),
            (AppxRemovalCategory.DeveloperTools, "AppxCatDeveloperTools"),
            (AppxRemovalCategory.XboxGaming, "AppxCatXboxGaming"),
        };

        foreach (var (cat, key) in groups)
        {
            var col = new ObservableCollection<AppxItemRow>();
            foreach (var entry in AppxRemovalCatalog.All.Where(e => e.Category == cat))
            {
                var row = new AppxItemRow(entry, OnAppxSelectionChanged);
                _allAppxItems.Add(row);
                col.Add(row);
            }
            AppxSections.Add(new AppxCategorySection(cat, Strings.Get(key), col));
        }
    }

    public async Task RefreshAppxAsync()
    {
        if (IsAppxBusy) return;
        IsAppxBusy = true;
        AppxProgressPercent = 20;
        AppxStatusMessage = Strings.Get("AppxScanningStatus");
        try
        {
            var installedCount = await ApplyDetectedAppxStatesAsync();
            AppxProgressPercent = 100;
            AppxStatusMessage = Strings.Format("AppxDetectedSummaryFormat", installedCount, _allAppxItems.Count);
        }
        catch (Exception ex)
        {
            AppxStatusMessage = ex.Message;
        }
        finally
        {
            IsAppxBusy = false;
        }
    }

    private async Task<int> ApplyDetectedAppxStatesAsync()
    {
        var states = await Task.Run(() => Services.V1.AppxRemoval.DetectAll());
        var map = states.ToDictionary(s => s.Entry.Id, StringComparer.OrdinalIgnoreCase);
        var installedCount = 0;
        foreach (var row in _allAppxItems)
        {
            if (map.TryGetValue(row.Id, out var st))
            {
                row.IsInstalled = st.IsInstalledForUser;
                row.IsProvisioned = st.IsProvisioned;
                if (st.IsPresent) installedCount++;
                row.IconImage = AppIconResolver.ResolveAppxIcon(st.InstallLocation, row.Entry.PackageNamePattern, row.DisplayName);
            }
        }
        return installedCount;
    }

    public bool OpenAppxStore(AppxItemRow row)
    {
        var uri = row.FallbackStoreUri ?? row.Entry.StoreUri;
        if (string.IsNullOrWhiteSpace(uri))
        {
            row.StatusText = Strings.Get("AppxNoInstallSource");
            return false;
        }

        var opener = OpenStoreUri ?? (Services.Data.Source == Data.DataSource.Fixture ? static _ => false : WebLinks.OpenMicrosoftStore);
        var opened = opener(uri);
        // Never report opening Microsoft Store as a successful installation and never flip IsInstalled to true.
        row.StatusText = opened ? Strings.Get("AppxOpenedStoreStatus") : Strings.Get("AppxOpenStoreFailed");
        return opened;
    }

    public void SetAllAppxSelected(bool selected)
    {
        foreach (var item in _allAppxItems)
            item.IsSelected = selected;
        OnAppxSelectionChanged();
    }

    public async Task RunAppxBatchAsync(bool install)
    {
        var targets = _allAppxItems.Where(i => i.IsSelected).ToList();
        if (targets.Count == 0) return;

        using var op = Services.V1.TryBeginOperation();
        if (op is null) { AppxStatusMessage = Strings.Get("OperationInProgress"); return; }
        IsAppxBusy = true;
        int ok = 0, storeFallback = 0, fail = 0, skipped = 0;
        try
        {
            for (var i = 0; i < targets.Count; i++)
            {
                var item = targets[i];
                AppxProgressPercent = (int)((i / (double)targets.Count) * 100);
                item.IsWorking = true;
                try
                {
                    if (install && !item.HasInstallSource)
                    {
                        skipped++;
                        item.FallbackStoreUri = null;
                        item.StatusText = Strings.Get("AppxNoInstallSource");
                        continue;
                    }

                    if (!install && !item.IsPresent && !Services.V1.IsSimulated)
                    {
                        skipped++;
                        item.StatusText = Strings.Get("AppxBadgeNotInstalled");
                        item.IsSelected = false;
                        continue;
                    }

                    AppxOperationResult res;
                    if (Services.V1.IsSimulated)
                    {
                        await Task.Delay(50);
                        res = new AppxOperationResult(
                            item.Id,
                            item.DisplayName,
                            true,
                            install ? "Installed (simulated)." : "Removed (simulated).",
                            install ? AppxOperationOutcome.Installed : AppxOperationOutcome.Removed);
                    }
                    else
                    {
                        res = await Task.Run(() => install
                            ? Services.V1.AppxRemoval.InstallPackage(item.Entry)
                            : Services.V1.AppxRemoval.RemovePackage(item.Entry));
                    }

                    item.StatusText = res.Message;
                    if (res.Outcome == AppxOperationOutcome.StoreFallbackAvailable)
                    {
                        // Official Store listing exists, but WinGet cannot install it: offer Store URI, NEVER mark installed!
                        storeFallback++;
                        item.FallbackStoreUri = res.StoreUri;
                    }
                    else if (res.Outcome == AppxOperationOutcome.Unavailable)
                    {
                        skipped++;
                        item.FallbackStoreUri = null;
                        item.StatusText = Strings.Get("AppxNoInstallSource");
                    }
                    else if (res.Succeeded)
                    {
                        ok++;
                        item.FallbackStoreUri = null;
                        if (Services.V1.IsSimulated)
                        {
                            item.IsInstalled = install;
                            if (!install) item.IsProvisioned = false;
                        }
                        item.IsSelected = false;
                    }
                    else
                    {
                        fail++;
                        if (install && !string.IsNullOrWhiteSpace(res.StoreUri))
                            item.FallbackStoreUri = res.StoreUri;
                    }
                }
                catch (Exception ex)
                {
                    fail++;
                    item.StatusText = ex.Message;
                }
                finally
                {
                    item.IsWorking = false;
                }
            }

            // Refresh actual Windows installed/provisioned states after live operations without overwriting batch status.
            if (!Services.V1.IsSimulated)
            {
                try { _ = await ApplyDetectedAppxStatesAsync(); } catch { }
            }

            AppxProgressPercent = 100;
            AppxStatusMessage = install && storeFallback > 0
                ? Strings.Format("AppxBatchDoneWithStoreFormat", ok, storeFallback, fail, skipped)
                : Strings.Format("AppxBatchDoneFormat", ok, fail, skipped);
            Services.V1.NotifyHistoryChanged();
        }
        finally
        {
            IsAppxBusy = false;
            OnAppxSelectionChanged();
        }
    }

    private void OnAppxSelectionChanged()
    {
        Raise(nameof(SelectedAppxCount));
        Raise(nameof(SelectedInstallableAppxCount));
        Raise(nameof(AppxSelectionSummary));
        UpdateAppxCommands();
    }

    private void UpdateAppxCommands()
    {
        ((RelayCommand)RefreshAppxCommand).Changed();
        ((RelayCommand)SelectAllAppxCommand).Changed();
        ((RelayCommand)ClearAppxSelectionCommand).Changed();
        ((RelayCommand)RemoveSelectedAppxCommand).Changed();
        ((RelayCommand)InstallSelectedAppxCommand).Changed();
        ((RelayCommand)OpenAppxStoreCommand).Changed();
    }

    private static string FallbackGlyph(string name)
    {
        var parts = name.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2) return $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[1][0])}";
        return name.Length >= 2 ? name[..2].ToUpperInvariant() : "AP";
    }
}
