using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed class StartupRowModel : Observable
{
    public override string ToString() => RowName;
    private bool _checked;
    private readonly Action _changed;

    public StartupRowModel(string plainName, string name, string? publisher, string source, string state, string costText, ChipSpec cost, ChipSpec eligibility, string? reason, string? detail,
        string? catalogEntryId, StartupSelection? selection, Action changed)
    {
        PlainName = plainName; Name = name; Publisher = publisher; SourceText = source; StateText = state; CostText = costText; Cost = cost; Eligibility = eligibility;
        Reason = reason; Detail = detail; CatalogEntryId = catalogEntryId; Selection = selection; _changed = changed;
    }

    public string PlainName { get; }
    public string Name { get; }
    public string? Publisher { get; }
    public string SourceText { get; }
    public string StateText { get; }
    public string CostText { get; }
    public ChipSpec Cost { get; }
    public bool IsMeasured => Cost.Look != ChipLook.Dashed;
    public ChipSpec Eligibility { get; }
    public string? Reason { get; }
    public bool HasReason => Reason is not null;
    public string? Detail { get; }
    public bool HasDetail => Detail is not null;
    public string? CatalogEntryId { get; }
    public StartupSelection? Selection { get; }
    public bool CanPick => CatalogEntryId is not null || Selection is not null;
    public string Meta => string.Join(" · ", new[] { Publisher, SourceText, StateText }.Where(x => !string.IsNullOrEmpty(x)));
    public string CheckName => $"{Name}, {SourceText}. {Eligibility.Text}";
    public string RowName => $"{Name}. {SourceText}. {StateText}. {CostText}. {Eligibility.Text}" + (Reason is null ? "" : ". " + Reason);

    public bool IsChecked { get => _checked; set { if (CanPick && Set(ref _checked, value)) _changed(); } }
}

public sealed class StartupViewModel : ScreenViewModel
{
    public const int PageSize = 50;
    private IReadOnlyList<StartupRowModel> _all = [];
    private int _visible = PageSize;
    private bool _noScanYet = true;

    public StartupViewModel(AppServices s) : base(s)
    {
        PreviewCommand = new RelayCommand(_ => Preview(), _ => SelectedCount > 0);
        ShowMoreCommand = new RelayCommand(_ => { _visible += PageSize; Raise(nameof(Rows)); Raise(nameof(CanShowMore)); Raise(nameof(ShownText)); Raise(nameof(HasShownText)); ShowMoreCommand!.Changed(); }, _ => CanShowMore);
    }

    public override string Key => "startup";
    public override string Title => Strings.Get("NavStartup");
    public override SymbolRegular Symbol => SymbolRegular.Rocket24;

    public RelayCommand PreviewCommand { get; }
    public RelayCommand ShowMoreCommand { get; }
    public IReadOnlyList<StartupRowModel> Rows => [.. _all.Take(_visible)];
    public bool NoScanYet { get => _noScanYet; private set => Set(ref _noScanYet, value); }
    public bool HasRows => _all.Count > 0;
    public bool Empty => !NoScanYet && _all.Count == 0;
    public string Summary { get; private set; } = "";
    public int SelectedCount => _all.Count(r => r.IsChecked);
    public string SelectedText => Fmt.S("StartupSelectedFormat", SelectedCount);
    public bool CanShowMore => _all.Count > _visible;
    public string ShownText => _all.Count > PageSize ? Fmt.S("StartupShownFormat", Math.Min(_visible, _all.Count), _all.Count) : "";
    public bool HasShownText => ShownText.Length > 0;

    public override void Refresh()
    {
        var m = Services.Data.LoadStartup();
        var ticked = _all.Where(r => r.IsChecked).Select(r => r.Name + "|" + r.SourceText).ToHashSet(StringComparer.Ordinal);
        NoScanYet = m.NoScanYet;
        _all = m.NoScanYet ? [] : [.. m.Rows.Select(r => Row(r, m.TemplateEntryId, m.AuthoritativeDecisions))];
        foreach (var r in _all.Where(r => ticked.Contains(r.Name + "|" + r.SourceText))) r.IsChecked = true;
        var pickable = _all.Count(r => r.CanPick);
        var measured = _all.Count(r => r.IsMeasured);
        Summary = _all.Count == 0 ? "" : Fmt.S("StartupSummaryFormat", _all.Count, pickable, measured);
        foreach (var name in new[] { nameof(Rows), nameof(HasRows), nameof(Empty), nameof(Summary), nameof(CanShowMore), nameof(ShownText), nameof(HasShownText) }) Raise(name);
        OnSelectionChanged();
    }

    private StartupRowModel Row(StartupRow r, string? templateEntryId, bool authoritativeDecisions)
    {
        var pickable = authoritativeDecisions ? r.Decision?.IsManuallyEligible == true : r.Eligibility == StartupEligibility.EligibleRunEntry;
        var scope = StartupTargetToken.ScopeOf(r.Source);
        var selection = authoritativeDecisions ? r.Selection
            : pickable && r.CatalogEntryId is null && templateEntryId is not null && scope is { } sc
                ? new StartupSelection(templateEntryId, StartupTargetToken.For(sc, r.Name)) : null;
        var entry = pickable ? r.CatalogEntryId : null;
        var canPick = entry is not null || selection is not null;
        var eligibility = !canPick && r.Eligibility == StartupEligibility.EligibleRunEntry ? StartupEligibility.ExplainedOnly : r.Eligibility;
        var reason = canPick ? null : r.Decision is { } decision ? Fmt.ManualReason(decision) : Strings.Get(pickable ? "StartupReason_NoTemplate" : "StartupReason_" + eligibility);
        var secs = r.CostSeconds is > 0 ? r.CostSeconds : null;
        return new StartupRowModel(r.Name, Fmt.Name(r.Name), r.Publisher is { Length: > 0 } p ? Fmt.Name(p) : null, Strings.Get("StartupSource_" + r.Source),
            Strings.Get(r.Enabled switch { true => "StartupStateOn", false => "StartupStateOff", _ => "StartupStateUnknown" }),
            secs is { } sec ? Fmt.S("StartupCostFormat", Fmt.Num(sec, "0.#")) : Strings.Get("StartupCostNotMeasured"), secs is null ? Present.NotMeasured() : Present.Evidence(EvidenceBasis.Measured),
            canPick ? Present.Actionability(FindingActionability.Actionable, ActionTier.NeedsOk) : Present.StartupEligibility(eligibility), reason,
            IsAdvanced ? Fmt.S("StartupDetailFormat", r.Id, r.CatalogEntryId ?? Strings.Get("StartupDetailDiscovered")) : null,
            entry, selection, OnSelectionChanged);
    }

    private void OnSelectionChanged()
    {
        Raise(nameof(SelectedCount)); Raise(nameof(SelectedText));
        PreviewCommand.Changed();
    }

    public void Preview()
    {
        var chosen = _all.Where(r => r.IsChecked).ToList();
        if (chosen.Count == 0) return;
        Services.PendingReview = new ReviewHandoff([.. chosen.Where(r => r.CatalogEntryId is not null).Select(r => r.CatalogEntryId!)],
            [.. chosen.Where(r => r.Selection is not null).Select(r => new StartupPick(r.PlainName, r.Selection!))]);
        Services.Navigate("home");
    }
}
