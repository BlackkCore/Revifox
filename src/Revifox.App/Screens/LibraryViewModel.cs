using System.Globalization;
using System.Windows.Data;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.CatalogView;
using StartupSource = Revifox.Core.StartupSource;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

/// <summary>The order of the Library's categories.</summary>
public enum LibraryCategory { Performance, Gaming, Privacy, Appearance, Apps, Repair, Other }

public enum LibraryScope { User, Machine, WhereFound }

/// <summary>One operation a row would perform, as the row presents it.</summary>
public sealed record LibraryOperation(string Kind, string Target, LibraryScope Scope, string Proposed, bool Restart);

/// <summary>One filter value; the empty key means "all".</summary>
public sealed record FilterChoice(string Key, string Label)
{
    public override string ToString() => Label;
}

/// <summary>One change in the Library: what it is, whether this PC can have it, and whether the user picked it.</summary>
public sealed class LibraryItem : Observable
{
    public override string ToString() => $"{Title}. {ScopeText}. {AvailabilityText}";
    private bool _isSelected, _isOpen, _isProtected;
    internal Action<bool>? Protect;
    private string _current = "";
    internal Action? Changed;

    public required string Id { get; init; }
    public required string EntryId { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public required LibraryCategory Category { get; init; }
    public required string GroupName { get; init; }
    public required LibraryScope Scope { get; init; }
    public required string ScopeText { get; init; }
    public required ActionTier Tier { get; init; }
    public required ReversibilityClass Reversibility { get; init; }
    public required string RiskText { get; init; }
    public required string AvailabilityText { get; init; }
    public required bool CanApply { get; init; }
    public required string ProposedText { get; init; }
    public required string RestartText { get; init; }
    public required string RequirementsText { get; init; }
    public required string TechnicalText { get; init; }
    /// <summary>Every operation behind this row. Scope, proposed state and restart are derived from all of them, not the first.</summary>
    public IReadOnlyList<LibraryOperation> Operations { get; init; } = [];
    public StartupSelection? Startup { get; init; }
    public string StartupName { get; init; } = "";
    /// <summary>False for the row that only leads to the startup list (it has no target of its own).</summary>
    public bool HasTarget { get; init; } = true;
    public bool IsSelectable => HasTarget && !IsProtected;
    /// <summary>A protected change or startup registration stays visible and cannot be picked, recommended or applied.</summary>
    public bool CanProtect => HasTarget;
    public bool IsProtected
    {
        get => _isProtected;
        set
        {
            if (!CanProtect || _isProtected == value) return;
            if (value) IsSelected = false;
            Set(ref _isProtected, value);
            Raise(nameof(IsSelectable));
            Protect?.Invoke(value);
        }
    }
    public string ProtectName => Strings.Get("LibraryProtect") + ": " + Title;
    public bool CanCheckCurrent { get; init; }
    public ICommand? CheckCommand { get; set; }
    public ICommand? OpenCommand { get; init; }
    public bool HasOpen => OpenCommand is not null;
    /// <summary>The label of the row's own button; the startup row leads to the startup list, a game row to a file picker.</summary>
    public string OpenText { get; init; } = Strings.Get("ButtonOpenStartupList");
    // Id, not EntryId: every discovered registration shares the template's entry id.
    public string RouteKey => $"library/{Category}/{Id}".ToLowerInvariant();
    public string CurrentText { get => _current; set => Set(ref _current, value); }
    public string CheckName => Title + ". " + AvailabilityText;
    /// <summary>On the item, not the control: a recycled row keeps its own state.</summary>
    public bool IsOpen { get => _isOpen; set => Set(ref _isOpen, value); }
    public string DetailsName => Strings.Get("ButtonDetails") + ": " + Title;
    public bool IsSelected { get => _isSelected; set { if (IsSelectable && Set(ref _isSelected, value)) Changed?.Invoke(); } }
}

/// <summary>Every admitted change, findable and pickable one by one. Picking changes nothing: the picks go to Home, where the one Optimize action is.</summary>
public sealed class LibraryViewModel : ScreenViewModel
{
    private readonly HashSet<string> _selected = new(StringComparer.Ordinal);
    private List<LibraryItem> _items = [];
    private ListCollectionView _view = new(new List<LibraryItem>());
    private string _search = "";
    private FilterChoice _category, _scope, _risk, _availability;

    public LibraryViewModel(AppServices s) : base(s)
    {
        static FilterChoice All(string key) => new("", Strings.Get(key));
        Categories = [All("FilterAllCategories"), .. Enum.GetValues<LibraryCategory>().Select(c => new FilterChoice(c.ToString(), Strings.Get("LibraryCategory_" + c)))];
        Scopes = [All("FilterAllScopes"), new("User", Strings.Get("Scope_User")), new("Machine", Strings.Get("Scope_Machine"))];
        Risks = [All("FilterAllRisks"), new("Safe", Strings.Get("Risk_Safe")), new("NeedsOk", Strings.Get("Risk_NeedsOk")), new("Permanent", Strings.Get("Risk_Permanent"))];
        Availabilities = [All("FilterAllAvailability"), new("Yes", Strings.Get("Filter_CanApply")), new("No", Strings.Get("Filter_PreviewOnly"))];
        (_category, _scope, _risk, _availability) = (Categories[0], Scopes[0], Risks[0], Availabilities[0]);
        ContinueCommand = new RelayCommand(_ => Continue(), _ => _selected.Count > 0);
        ClearCommand = new RelayCommand(_ => { foreach (var i in _items) i.IsSelected = false; _selected.Clear(); RaiseSelection(); }, _ => _selected.Count > 0);
    }

    public override string Key => "library";
    public override string Title => Strings.Get("NavLibrary");
    public override SymbolRegular Symbol => SymbolRegular.Library24;

    public IReadOnlyList<FilterChoice> Categories { get; }
    public IReadOnlyList<FilterChoice> Scopes { get; }
    public IReadOnlyList<FilterChoice> Risks { get; }
    public IReadOnlyList<FilterChoice> Availabilities { get; }
    public RelayCommand ContinueCommand { get; }
    public RelayCommand ClearCommand { get; }

    public string Search { get => _search; set { if (Set(ref _search, value ?? "")) Filter(); } }
    public FilterChoice Category { get => _category; set { if (value is not null && Set(ref _category, value)) Filter(); } }
    public FilterChoice Scope { get => _scope; set { if (value is not null && Set(ref _scope, value)) Filter(); } }
    public FilterChoice Risk { get => _risk; set { if (value is not null && Set(ref _risk, value)) Filter(); } }
    public FilterChoice Availability { get => _availability; set { if (value is not null && Set(ref _availability, value)) Filter(); } }

    public IReadOnlyList<LibraryItem> Items => _items;
    public ListCollectionView View { get => _view; private set => Set(ref _view, value); }
    public bool CatalogAvailable { get; private set; } = true;
    public bool NothingMatches => CatalogAvailable && View.Count == 0;
    public string Summary { get; private set; } = "";
    public string SelectedText => Fmt.S("HomeStartupSelectedFormat", _selected.Count);
    /// <summary>Every catalog entry's way in, for the route coverage audit.</summary>
    public IReadOnlyList<LibraryRouteRecord> Routes => [.. _items.Where(i => i.Startup is null).Select(i => new LibraryRouteRecord(i.EntryId, i.Category.ToString(), i.RouteKey))];

    public override void Refresh()
    {
        var m = Services.Data.LoadReview();
        var startup = Services.Data.LoadStartup();
        CatalogAvailable = m.CatalogAvailable;
        var byEntry = startup.Rows.Where(r => r.CatalogEntryId is not null).ToLookup(r => r.CatalogEntryId!, StringComparer.Ordinal);
        var items = m.Options.Select(o => FromOption(o, byEntry[o.EntryId].FirstOrDefault(), startup.NoScanYet)).ToList();
        items.AddRange(m.GameOptions.Select(o => FromOption(o, null, true, choose: () => ChooseGame(o))));
        foreach (var r in startup.Rows.Where(r => r.Selection is not null)) items.Add(FromStartup(r));
        if (m.TemplateEntryId is { } template) items.Add(AnyStartup(template));

        foreach (var item in items)
        {
            item.IsProtected = Services.Settings.Optimization.IsProtected(item.Startup is null ? item.EntryId : null, item.Startup?.Token);
            item.IsSelected = _selected.Contains(item.Id);
            item.Protect = on => SetProtected(item, on);
            item.Changed = () => { if (item.IsSelected) _selected.Add(item.Id); else _selected.Remove(item.Id); RaiseSelection(); };
            if (item.CanCheckCurrent) item.CheckCommand = new RelayCommand(_ => _ = CheckCurrentAsync(item));
        }
        _selected.IntersectWith(items.Where(i => i.IsSelectable).Select(i => i.Id));
        _items = [.. items.OrderBy(i => i.Category).ThenBy(i => i.GroupName, StringComparer.CurrentCulture).ThenBy(i => i.IsSelectable ? 0 : 1).ThenBy(i => i.Title, StringComparer.CurrentCulture)];
        var view = new ListCollectionView(_items) { Filter = o => Matches((LibraryItem)o) };
        view.GroupDescriptions.Add(new PropertyGroupDescription(nameof(LibraryItem.GroupName)));
        View = view;
        Summary = Fmt.S("AvailabilitySummary", m.Options.Count(o => CanApply(o.Availability)), m.Options.Count);
        Raise(nameof(Items));
        Raise(nameof(CatalogAvailable));
        Raise(nameof(Summary));
        Raise(nameof(NothingMatches));
        RaiseSelection();
        if (Services.PendingLibraryCategory is { } wanted)
        {
            Services.PendingLibraryCategory = null;
            Search = "";
            Category = Categories.FirstOrDefault(c => c.Key == wanted) ?? Categories[0];
        }
    }

    // A discovered registration is protected by its own token (the engine's typed startup exclusion), never by the shared template id.
    private void SetProtected(LibraryItem item, bool on)
    {
        var intent = Services.Settings.Optimization;
        var key = item.Startup?.Token ?? item.EntryId;
        var others = (item.Startup is null ? intent.ProtectedEntryIds : intent.ProtectedTargetRefs).Where(k => k != key);
        Services.Settings.Optimization = item.Startup is null
            ? intent with { ProtectedEntryIds = [.. on ? others.Append(key) : others] }
            : intent with { ProtectedTargetRefs = [.. on ? others.Append(key) : others] };
    }

    private void Filter()
    {
        View.Refresh();
        Raise(nameof(NothingMatches));
    }

    private bool Matches(LibraryItem i) =>
        (Category.Key.Length == 0 || i.Category.ToString() == Category.Key)
        && (Scope.Key.Length == 0 || i.Operations.Select(o => o.Scope).Append(i.Scope).Any(s => s.ToString() == Scope.Key || s == LibraryScope.WhereFound))
        && (Risk.Key.Length == 0 || (Risk.Key == "Permanent" ? i.Reversibility != ReversibilityClass.Reversible : i.Tier.ToString() == Risk.Key))
        && (Availability.Key.Length == 0 || (Availability.Key == "Yes") == i.CanApply)
        && (Search.Trim() is not { Length: > 0 } text
            || new[] { i.Title, i.Explanation, i.GroupName, i.TechnicalText }.Any(v => v.Contains(text, StringComparison.CurrentCultureIgnoreCase)));

    private void RaiseSelection()
    {
        Raise(nameof(SelectedText));
        ContinueCommand.Changed();
        ClearCommand.Changed();
    }

    /// <summary>The user picks the .exe in the system file picker; the path goes to Review as an untrusted choice that the engine host opens and identifies itself.</summary>
    private void ChooseGame(FixOption option)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = Strings.Get("ChooseGameTitle"), Filter = Strings.Get("ChooseGameFilter") + "|*.exe", DereferenceLinks = false, AddToRecent = false };
        if (dialog.ShowDialog(System.Windows.Application.Current.MainWindow) != true || !Revifox.Core.GpuExecutablePath.IsWellFormed(dialog.FileName))
        {
            if (dialog.FileName is { Length: > 0 })
                System.Windows.MessageBox.Show(Strings.Get("ChooseGameRefused"), "Revifox", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning, System.Windows.MessageBoxResult.OK,
                    System.Globalization.CultureInfo.CurrentUICulture.TextInfo.IsRightToLeft ? System.Windows.MessageBoxOptions.RtlReading | System.Windows.MessageBoxOptions.RightAlign : System.Windows.MessageBoxOptions.None);
            return;
        }
        var title = Fmt.S("ItemGameTitle", option.Title, Fmt.Name(System.IO.Path.GetFileName(dialog.FileName)));
        Services.PendingReview = new ReviewHandoff([], [new StartupPick(title, StartupSelection.ForGame(option.EntryId, dialog.FileName))], PreTick: true);
        Services.Navigate("home");
    }

    private void Continue()
    {
        var chosen = _items.Where(i => _selected.Contains(i.Id)).ToList();
        if (chosen.Count == 0) return;
        Services.PendingReview = new ReviewHandoff(
            [.. chosen.Where(i => i.Startup is null).Select(i => i.EntryId)],
            [.. chosen.Where(i => i.Startup is not null).Select(i => new StartupPick(i.StartupName, i.Startup!))],
            PreTick: true);
        Services.Navigate("home");
    }

    /// <summary>The engine's own read of the current value, through the same preview Optimize runs. It starts the engine, so only the user asks for it.</summary>
    public async Task CheckCurrentAsync(LibraryItem item)
    {
        if (Services.DiagnosisOnly || Services.Engine.IsDiagnosisOnly) { item.CurrentText = Strings.Get("ReviewDiagnosisOnlyNote"); return; }
        item.CurrentText = Strings.Get("LibraryChecking");
        try
        {
            var batch = "ui-" + Guid.NewGuid().ToString("N");
            var plan = item.Startup is { } pick
                ? await Services.Engine.PlanStartupAsync(batch, [pick], CancellationToken.None)
                : await Services.Engine.PlanAsync(batch, [item.EntryId], [item.EntryId], CancellationToken.None);
            var changes = plan.Entries.SelectMany(e => e.Changes).Where(c => c.Current is not null).Select(c => Fmt.S("ChangeFromToFormat", c.Description, c.Current!, c.Target)).ToList();
            item.CurrentText = changes.Count > 0 ? string.Join(" ", changes) : plan.Entries.FirstOrDefault()?.Reason is { Length: > 0 } reason ? reason : Strings.Get("LibraryCurrentUnknown");
        }
        catch (Exception ex) when (ex is EngineUnavailableException or EngineNotDryRunException)
        {
            item.CurrentText = Strings.Get("LibraryCheckFailed");
        }
    }

    private static bool CanApply(AvailabilityKind? kind) => kind is { } k && new EntryAvailability(k).CanApply;

    private LibraryItem FromOption(FixOption o, StartupRow? found, bool noScan, Action? choose = null)
    {
        var ops = o.Catalog?.Operations ?? [];
        var op = ops.Count > 0 ? ops[0] : new CatalogOperationInfo("", "", "");
        var (category, group) = Classify(op, o.Category, o.Catalog?.Category);
        var effects = ops.Select(x => new LibraryOperation(x.Kind, x.Target, ScopeOf(x), Proposed(x), NeedsRestart(x))).ToList();
        var scopes = effects.Select(e => e.Scope).Distinct().ToList();
        // The broadest reach leads; the text still names every one.
        var scope = scopes.Count == 0 ? ScopeOf(op) : scopes.Contains(LibraryScope.Machine) ? LibraryScope.Machine : scopes[0];
        var proposed = effects.Select(e => e.Proposed).Distinct(StringComparer.Ordinal).ToList();
        var isStartup = op.Kind == "DisableStartupEntry";
        var technical = new List<string> { Fmt.S("ReviewEntryFormat", o.EntryId) };
        technical.AddRange(ops.Select(x => Fmt.Name($"{x.Kind} {x.Target} {x.Value}".Trim())));
        if (o.Catalog is { FeatureVersions.Count: > 0 } c) technical.Add(Fmt.S("LibraryVersionsFormat", Fmt.Name(string.Join(", ", c.FeatureVersions))));
        var requires = (o.Catalog?.DependencyChecks ?? []).Select(d => Strings.Get("Dependency_" + d))
            .Concat((o.Catalog?.Prerequisites ?? []).Select(id => Fmt.S("LibraryPrerequisiteFormat", id))).ToList();
        return new LibraryItem
        {
            Id = o.EntryId,
            EntryId = o.EntryId,
            Title = o.Title,
            Explanation = o.Body,
            Category = category,
            GroupName = group,
            Scope = scope,
            ScopeText = string.Join(Strings.Get("ListSeparator"), scopes.DefaultIfEmpty(scope).Select(s => Strings.Get("Scope_" + s))),
            Operations = effects,
            Tier = o.Tier,
            Reversibility = o.Reversibility,
            RiskText = Present.Reversibility(o.Reversibility).Text,
            AvailabilityText = Strings.Get("Availability_" + (o.Availability ?? AvailabilityKind.Unknown)),
            CanApply = CanApply(o.Availability),
            ProposedText = proposed.Count > 1 ? string.Join("\n", effects.Select(e => Fmt.Name(e.Target) + ": " + e.Proposed)) : proposed.FirstOrDefault() ?? Proposed(op),
            RestartText = Strings.Get(effects.Any(e => e.Restart) ? "RestartNeeded" : "RestartNone"),
            RequirementsText = requires.Count > 0 ? string.Join(" ", requires) : Strings.Get("LibraryNoRequirements"),
            TechnicalText = string.Join("\n", technical),
            CanCheckCurrent = !isStartup && choose is null,
            HasTarget = choose is null,
            OpenCommand = choose is null ? null : new RelayCommand(_ => choose()),
            OpenText = Strings.Get("ButtonChooseGame"),
            CurrentText = !isStartup ? Strings.Get("LibraryCurrentNotRead")
                : Strings.Get(found is null ? (noScan ? "LibraryCurrentNotRead" : "LibraryStartupNotFound") : StartupState(found.Enabled)),
        };
    }

    private static LibraryItem FromStartup(StartupRow r) => new()
    {
        Id = "startup:" + r.Selection!.Token,
        EntryId = r.Selection.EntryId,
        Title = Fmt.S("ItemStartupTitle", Fmt.Name(r.Name)),
        Explanation = Strings.Get("ItemStartupBody"),
        Category = LibraryCategory.Performance,
        GroupName = Group(LibraryCategory.Performance, "LibrarySub_Startup"),
        Scope = ScopeOf(r.Source),
        ScopeText = Strings.Get("StartupSource_" + r.Source),
        Tier = ActionTier.NeedsOk,
        Reversibility = ReversibilityClass.Reversible,
        RiskText = Present.Reversibility(ReversibilityClass.Reversible).Text,
        AvailabilityText = Strings.Get("LibraryDiscoveredAvailability"),
        CanApply = true,
        ProposedText = Strings.Get("StartupStateOff"),
        RestartText = Strings.Get("RestartNone"),
        RequirementsText = Strings.Get("LibraryNoRequirements"),
        Operations = [new("DisableStartupEntry", r.Selection.Token, ScopeOf(r.Source), Strings.Get("StartupStateOff"), false)],
        TechnicalText = Fmt.S("ReviewEntryFormat", r.Selection.EntryId + " / " + r.Selection.Token),
        Startup = r.Selection,
        StartupName = r.Name,
        CurrentText = Strings.Get(StartupState(r.Enabled)),
    };

    private LibraryItem AnyStartup(string template) => new()
    {
        Id = template,
        EntryId = template,
        Title = Strings.Get("LibraryAnyStartupTitle"),
        Explanation = Strings.Get("LibraryAnyStartupBody"),
        Category = LibraryCategory.Performance,
        GroupName = Group(LibraryCategory.Performance, "LibrarySub_Startup"),
        Scope = LibraryScope.WhereFound,
        ScopeText = Strings.Get("Scope_WhereFound"),
        Tier = ActionTier.NeedsOk,
        Reversibility = ReversibilityClass.Reversible,
        RiskText = Present.Reversibility(ReversibilityClass.Reversible).Text,
        AvailabilityText = Strings.Get("LibraryDiscoveredAvailability"),
        CanApply = true,
        ProposedText = Strings.Get("StartupStateOff"),
        RestartText = Strings.Get("RestartNone"),
        RequirementsText = Strings.Get("LibraryNoRequirements"),
        TechnicalText = Fmt.S("ReviewEntryFormat", template),
        HasTarget = false,
        OpenCommand = new RelayCommand(_ => Services.Navigate("startup")),
        CurrentText = Strings.Get("LibraryCurrentNotRead"),
    };

    private static string Group(LibraryCategory category, string sub) => Strings.Get("LibraryCategory_" + category) + ": " + Strings.Get(sub);

    private static (LibraryCategory, string) Classify(CatalogOperationInfo op, FixCategory fix, CatalogCategory? file)
    {
        var (category, sub) = op.Kind switch
        {
            _ when file == CatalogCategory.Gaming => (LibraryCategory.Gaming, op.Target.StartsWith("graphics.", StringComparison.Ordinal) ? "LibrarySub_Graphics" : "LibrarySub_GameFeatures"),
            "DisableStartupEntry" => (LibraryCategory.Performance, "LibrarySub_Startup"),
            "SetServiceStartType" => (LibraryCategory.Performance, "LibrarySub_Services"),
            "SetPowerSetting" => (LibraryCategory.Performance, "LibrarySub_Power"),
            "SetNetworkDns" => (LibraryCategory.Performance, "LibrarySub_Network"),
            "DisableScheduledTask" => (LibraryCategory.Privacy, "LibrarySub_Telemetry"),
            "SetRegistryValue" when op.Target.StartsWith("visual-effects.", StringComparison.Ordinal) => (LibraryCategory.Appearance, "LibrarySub_Effects"),
            "SetRegistryValue" when op.Target.StartsWith("privacy.", StringComparison.Ordinal) || op.Target.StartsWith("ai.", StringComparison.Ordinal) || op.Target == "shell.tips-and-suggestions" => (LibraryCategory.Privacy, "LibrarySub_Telemetry"),
            "SetRegistryValue" => (LibraryCategory.Appearance, "LibrarySub_Desktop"),
            "SetPerAppGpuPreference" => (LibraryCategory.Gaming, "LibrarySub_Graphics"),
            "RemoveAppPackage" or "RemoveProvisionedPackage" or "UninstallMsiProduct" => (LibraryCategory.Apps, "LibrarySub_Removal"),
            "CleanRegenerableLocation" => (LibraryCategory.Repair, "LibrarySub_Cleanup"),
            "SetWindowsOptionalFeature" => (LibraryCategory.Repair, "LibrarySub_Features"),
            _ => (LibraryCategory.Other, fix == FixCategory.Startup ? "LibrarySub_Startup" : "LibrarySub_Other"),
        };
        return (category, Group(category, sub));
    }

    /// <summary>The engine's own rule (which operations change only the requesting user), mirrored for display; the engine decides again.</summary>
    public static LibraryScope ScopeOf(CatalogOperationInfo op) => op.Kind switch
    {
        "SetRegistryValue" => op.Target == "graphics.hardware-gpu-scheduling" ? LibraryScope.Machine : LibraryScope.User,
        "DisableStartupEntry" => LibraryScope.WhereFound,
        "RemoveAppPackage" or "SetPerAppGpuPreference" => LibraryScope.User,
        "UninstallMsiProduct" => op.Value is "User64" or "User32" ? LibraryScope.User : LibraryScope.Machine,
        "CleanRegenerableLocation" => op.Target == "ThumbnailCache" ? LibraryScope.User : LibraryScope.Machine,
        _ => LibraryScope.Machine,
    };

    private static string StartupState(bool? enabled) => enabled switch { true => "StartupStateOn", false => "StartupStateOff", _ => "StartupStateUnknown" };

    private static LibraryScope ScopeOf(StartupSource source) => source switch
    {
        StartupSource.RunKeyUser or StartupSource.StartupFolderUser => LibraryScope.User,
        StartupSource.RunKeyMachine or StartupSource.RunKey32 or StartupSource.StartupFolderMachine or StartupSource.ServiceAuto => LibraryScope.Machine,
        _ => LibraryScope.WhereFound,
    };

    private static bool NeedsRestart(CatalogOperationInfo op) => op.Kind == "SetWindowsOptionalFeature" || op.Target == "graphics.hardware-gpu-scheduling";

    private static string Proposed(CatalogOperationInfo op)
    {
        var number = double.TryParse(op.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
        return op.Kind switch
        {
            "SetRegistryValue" when op.Target == "graphics.hardware-gpu-scheduling" => Strings.Get(op.Value == "2" ? "StateOn" : "StateOff"),
            "SetRegistryValue" when op.Target.EndsWith("-ms", StringComparison.Ordinal) => Fmt.S("StateMillisecondsFormat", number),
            "SetRegistryValue" => Strings.Get(op.Value == "0" ? "StateOff" : "StateOn"),
            "SetServiceStartType" => Fmt.S("StateServiceFormat", Strings.Get("ServiceStart_" + op.Value)),
            "DisableScheduledTask" => Strings.Get("StateOff"),
            "DisableStartupEntry" => Strings.Get("StartupStateOff"),
            "RemoveAppPackage" or "RemoveProvisionedPackage" or "UninstallMsiProduct" => Strings.Get("StateRemoved"),
            "SetWindowsOptionalFeature" => Strings.Get(op.Value == "Enabled" ? "StateOn" : "StateOff"),
            "SetPerAppGpuPreference" => Strings.Get("GpuPreference_" + op.Value),
            "SetNetworkDns" => op.Value == "Dhcp" ? Strings.Get("DnsAutomatic") : Fmt.Name(op.Value),
            "CleanRegenerableLocation" => Strings.Get("StateDeleted"),
            "SetPowerSetting" when op.Target.Contains("Timeout", StringComparison.Ordinal) => Fmt.S("StateMinutesFormat", number / 60),
            "SetPowerSetting" when op.Target.Contains("Processor", StringComparison.Ordinal) => Fmt.S("StatePercentFormat", number),
            "SetPowerSetting" => Strings.Get(op.Value == "0" ? "StateOff" : "StateOn"),
            _ => Strings.Get("LibraryCurrentUnknown"),
        };
    }
}
