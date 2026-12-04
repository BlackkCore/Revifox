using System.Collections.ObjectModel;
using System.Windows.Data;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc.Contracts;
using Wpf.Ui.Controls;

namespace Revifox.App.Screens;

public sealed record PlanLine(string Title, string Disposition, string Reason, IReadOnlyList<string> Changes);

public sealed class ReviewViewModel : ScreenViewModel
{
    private BannerView? _banner;
    private bool _busy, _hasPlan, _catalogAvailable = true;
    private IReadOnlyList<PlanLine> _plan = [];
    private string _planMode = "";
    private readonly ObservableCollection<ApprovalItem> _items = [];
    private Dictionary<string, FixOption> _byId = [];
    private readonly Dictionary<string, StartupSelection> _startup = new(StringComparer.Ordinal);
    private readonly ObservableCollection<ApprovalItem> _confirm = [];
    private readonly Dictionary<string, PlanEntry> _confirmedEntries = new(StringComparer.Ordinal);
    private bool _engineLive;
    private int _revocations;

    public ReviewViewModel(AppServices s) : base(s)
    {
        s.ApplyRevoked += () => { _revocations++; ClearConfirm(); EngineLive = false; };
        ItemsView = new ListCollectionView(_items);
        ItemsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ApprovalItem.Group)));
        PlanCommand = new RelayCommand(_ => _ = PlanAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly && _items.Any(i => i.IsChecked));
        PlanSafeFixesCommand = new RelayCommand(_ => _ = PlanSafeFixesAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly);
        ApplyCommand = new RelayCommand(_ => _ = ApplyAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly && _confirm.Any(i => i.IsChecked) && (!NeedsAcceptance || WarningAccepted));
    }

    public RelayCommand ApplyCommand { get; }
    public bool PortableDiagnosisOnly => Services.Engine.IsDiagnosisOnly;
    public ObservableCollection<ApprovalItem> ConfirmItems => _confirm;
    public bool HasConfirm => _confirm.Count > 0;
    public bool EngineLive { get => _engineLive; private set { if (Set(ref _engineLive, value)) { Raise(nameof(EngineLabel)); Raise(nameof(ModeNote)); Raise(nameof(ChecklistIntro)); } } }
    public string ModeNote => Strings.Get(Services.DiagnosisOnly ? "ReviewDiagnosisOnlyNote" : PortableDiagnosisOnly ? "ReviewPortableNote" : EngineLive ? "ReviewLiveNote" : "ReviewDryRunNote");
    private int _availableCount;
    private bool _knownAvailability;

    public string ChecklistIntro => Strings.Get(EngineLive ? "ChecklistIntroLive" : "ChecklistIntro")
        + (_knownAvailability && !Services.DiagnosisOnly && !PortableDiagnosisOnly ? " " + Fmt.S("AvailabilitySummary", _availableCount, _byId.Count) : "");

    private string AvailabilityNote(FixOption o) => o.Availability is not { } a || Services.DiagnosisOnly || PortableDiagnosisOnly ? "" : " " + Strings.Get("Availability_" + a);

    private void ClearConfirm()
    {
        foreach (var i in _confirm) i.PropertyChanged -= OnConfirmChanged;
        _confirm.Clear();
        _confirmedEntries.Clear();
        Raise(nameof(HasConfirm));
        AcceptanceChanged();
    }

    private void OnConfirmChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e) => AcceptanceChanged();

    private void AcceptanceChanged()
    {
        _warningAccepted = false;
        Raise(nameof(WarningAccepted));
        Raise(nameof(NeedsAcceptance));
        Raise(nameof(WarningText));
        ApplyCommand.Changed();
    }

    private static string WarningOf(PlanEntry e) => string.Join(" ", new[] { e.Untested ? Strings.Get("WarningUntested") : null, e.OutOfSupport ? Strings.Get("WarningOutOfSupport") : null }.Where(t => t is not null));

    private IEnumerable<PlanEntry> TickedWarned() => _confirm.Where(i => i.IsChecked && i.Id is not null).Select(i => _confirmedEntries[i.Id!]).Where(e => e.Untested || e.OutOfSupport);

    public bool NeedsAcceptance => TickedWarned().Any();
    public string WarningText => string.Join(" ", TickedWarned().Select(WarningOf).Distinct(StringComparer.Ordinal));
    private bool _warningAccepted;
    public bool WarningAccepted { get => _warningAccepted; set { if (Set(ref _warningAccepted, value)) ApplyCommand.Changed(); } }

    private async Task OfferConfirmAsync(IEnumerable<(PlanEntry Entry, PlanLine Line)> planned, int revocations)
    {
        ClearConfirm();
        var live = false;
        if (Services.Engine.Connection == EngineConnection.Connected && !Services.ApplySuppressed)
        {
            try
            {
                var status = await Services.Engine.GetStatusAsync(CancellationToken.None);
                live = !status.DryRun;
                if (status.HasUnresolvedRecovery)
                    Banner = BannerView.Heads(Strings.Get("ApplyBlockedUnresolvedRecovery"));
            }
            catch (EngineUnavailableException) { }
        }
        EngineLive = live && !Services.ApplySuppressed && revocations == _revocations;
        if (!EngineLive) return;
        foreach (var (e, line) in planned)
        {
            if (!RequestValidator.IsDigest(e.Digest) || e.Disposition != WireDisposition.Planned || e.Tier is not { } tier || e.Reversibility is not { } rev) continue;
            var warning = WarningOf(e);
            var item = new ApprovalItem(line.Title, (warning.Length > 0 ? warning + " " : "") + string.Join(" ", line.Changes), rev switch { WireReversibility.Reversible => ReversibilityClass.Reversible, WireReversibility.PartlyReversible => ReversibilityClass.PartlyReversible, _ => ReversibilityClass.NotReversible },
                tier == WireTier.Safe ? ActionTier.Safe : ActionTier.NeedsOk, isChecked: tier == WireTier.Safe && warning.Length == 0, id: e.EntryId);
            if (!_confirmedEntries.TryAdd(e.EntryId, e)) continue;
            item.PropertyChanged += OnConfirmChanged;
            _confirm.Add(item);
        }
        Raise(nameof(HasConfirm));
        ApplyCommand.Changed();
    }

    public async Task ApplyAsync()
    {
        var ticked = _confirm.Where(i => i.IsChecked && i.Id is not null).ToList();
        if (ticked.Count == 0 || Busy || Services.ApplySuppressed || (NeedsAcceptance && !WarningAccepted)) return;
        var accepted = TickedWarned().Select(e => e.EntryId).ToList();
        var entries = ticked.Select(i => _confirmedEntries[i.Id!]).ToList();
        var digests = entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList();
        var approved = entries.Where(e => e.Tier == WireTier.NeedsOk).Select(e => e.EntryId).ToList();
        var titles = ticked.ToDictionary(i => i.Id!, i => i.Title, StringComparer.Ordinal);
        Busy = true;
        Banner = null;
        try
        {
            var r = await Services.Engine.ApplyAsync("apply-" + Guid.NewGuid().ToString("N"), digests, approved, accepted, CancellationToken.None);
            Plan = [.. r.Entries.Select(e => Line(e, titles.GetValueOrDefault(e.EntryId, e.EntryId)))];
            PlanMode = Strings.Get("PlanModeApplied");
            HasPlan = true;
            Banner = r.Halted || r.Entries.Any(e => e.Disposition != WireDisposition.Executed) ? BannerView.Heads(Strings.Get("ApplyPartial")) : BannerView.Good(Strings.Get("ApplyDone"));
        }
        catch (EngineNotLiveException) { EngineLive = false; Banner = BannerView.Problem(Strings.Get("ApplyNotLive")); }
        catch (EngineUnavailableException ex) when (ex.Code == ErrorCode.PreviewChanged)
        {
            Banner = BannerView.Heads(Strings.Get("ApplyPreviewChanged"));
        }
        catch (EngineUnavailableException ex) when (ex.Code == ErrorCode.UnresolvedRecovery)
        {
            Banner = BannerView.Heads(Strings.Get("ApplyBlockedUnresolvedRecovery"));
        }
        catch (EngineUnavailableException) { Banner = BannerView.Heads(Strings.Get("ApplyEngineUnavailable")); }
        finally
        {
            ClearConfirm();
            Busy = false;
            Raise(nameof(EngineLabel));
        }
    }

    public override string Key => "review";
    public override string GroupKey => "NavGroupFix";
    public override string Title => Strings.Get("NavReview");
    public override SymbolRegular Symbol => SymbolRegular.TaskListSquareLtr24;

    public RelayCommand PlanCommand { get; }
    public RelayCommand PlanSafeFixesCommand { get; }
    public ObservableCollection<ApprovalItem> Items => _items;
    public ListCollectionView ItemsView { get; }
    public bool CatalogAvailable { get => _catalogAvailable; private set => Set(ref _catalogAvailable, value); }
    public bool HasOptions => _items.Count > 0;
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) { PlanCommand.Changed(); PlanSafeFixesCommand.Changed(); ApplyCommand.Changed(); } } }
    public BannerView? Banner { get => _banner; private set => Set(ref _banner, value); }
    public bool HasPlan { get => _hasPlan; private set => Set(ref _hasPlan, value); }
    public IReadOnlyList<PlanLine> Plan { get => _plan; private set => Set(ref _plan, value); }
    public string PlanMode { get => _planMode; private set => Set(ref _planMode, value); }
    public EngineConnection Connection => Services.Engine.Connection;
    public string EngineLabel => Strings.Get(Services.DiagnosisOnly ? "Engine_DiagnosisOnly" : PortableDiagnosisOnly ? "Engine_PortableDiagnosisOnly" : EngineLive && Services.Engine.Connection == EngineConnection.Connected ? "Engine_ConnectedLive" : "Engine_" + Services.Engine.Connection);

    private static int CategoryOrder(FixCategory c) => c switch { FixCategory.Startup => 0, FixCategory.Debloat => 1, FixCategory.Gaming => 2, FixCategory.Cleanup => 3, _ => 4 };

    public override void Refresh()
    {
        var m = Services.Data.LoadReview();
        CatalogAvailable = m.CatalogAvailable;
        _byId = m.Options.ToDictionary(o => o.EntryId);
        foreach (var old in _items) old.PropertyChanged -= OnItemChanged;
        _items.Clear();
        _startup.Clear();
        var handoff = Services.PendingReview;
        Services.PendingReview = null;
        var ticked = handoff?.EntryIds.ToHashSet(StringComparer.Ordinal) ?? [];
        bool PreTick(FixOption o) => handoff?.PreTick == true && o.Reversibility == ReversibilityClass.Reversible && ticked.Contains(o.EntryId);
        string Detail(string body, string entry) => IsAdvanced ? body + " " + Fmt.S("ReviewEntryFormat", entry) : body;
        var rows = new List<(int Order, ApprovalItem Item)>();
        foreach (var o in m.Options)
            rows.Add((CategoryOrder(o.Category), new ApprovalItem(o.Title, Detail(o.Body, o.EntryId) + AvailabilityNote(o), o.Reversibility, o.Tier, isChecked: PreTick(o), id: o.EntryId, group: Strings.Get("ReviewGroup_" + o.Category))));
        foreach (var pick in handoff?.Startup ?? [])
        {
            var key = "startup:" + pick.Selection.Token;
            if (_startup.ContainsKey(key)) continue;
            _startup[key] = pick.Selection;
            rows.Add((CategoryOrder(FixCategory.Startup), new ApprovalItem(Fmt.S("ItemStartupTitle", Fmt.Name(pick.Title)), Detail(Strings.Get("ItemStartupBody"), pick.Selection.EntryId + " / " + pick.Selection.Token),
                ReversibilityClass.Reversible, ActionTier.NeedsOk, isChecked: true, id: key, group: Strings.Get("ReviewGroup_" + FixCategory.Startup))));
        }
        foreach (var (_, item) in rows.OrderBy(r => r.Order)) { item.PropertyChanged += OnItemChanged; _items.Add(item); }
        HasPlan = false; Plan = [];
        _availableCount = m.Options.Count(o => o.Availability is { } a && new Revifox.CatalogView.EntryAvailability(a).CanApply);
        _knownAvailability = m.Options.Any(o => o.Availability is not null);
        Raise(nameof(ChecklistIntro));
        ClearConfirm();
        var skipped = ticked.Count(id => !_byId.ContainsKey(id));
        Banner = skipped > 0 ? BannerView.Note(Fmt.S("ReviewSkippedFormat", skipped)) : null;
        Raise(nameof(HasOptions));
        Raise(nameof(EngineLabel));
        PlanCommand.Changed();
    }

    private void OnItemChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e) => PlanCommand.Changed();

    public async Task PlanAsync()
    {
        var ticked = _items.Where(i => i.IsChecked && i.Id is not null).ToList();
        if (ticked.Count == 0 || Busy) return;
        var picks = ticked.Where(i => _startup.ContainsKey(i.Id!)).ToList();
        var chosen = ticked.Except(picks).Select(i => i.Id!).ToList();
        Busy = true;
        Banner = null;
        ClearConfirm();
        var revocations = _revocations;
        try
        {
            var lines = new List<PlanLine>();
            var catalogPlan = new List<(PlanEntry, PlanLine)>();
            PlanResult? first = null;
            var halted = false;
            if (chosen.Count > 0)
            {
                var result = await Services.Engine.PlanAsync("ui-" + Guid.NewGuid().ToString("N"), chosen, chosen, CancellationToken.None);
                first = result;
                halted |= result.Halted;
                catalogPlan.AddRange(result.Entries.Select(e => (e, Line(e, _byId.TryGetValue(e.EntryId, out var o) ? o.Title : e.EntryId))));
                lines.AddRange(catalogPlan.Select(p => p.Item2));
            }
            var startupRefused = false;
            if (picks.Count > 0)
            {
                try
                {
                    var result = await Services.Engine.PlanStartupAsync("ui-" + Guid.NewGuid().ToString("N"), [.. picks.Select(i => _startup[i.Id!])], CancellationToken.None);
                    first ??= result;
                    halted |= result.Halted;
                    lines.AddRange(result.Entries.Select((e, n) => Line(e, n < picks.Count ? picks[n].Title : e.EntryId)));
                }
                catch (EngineUnavailableException) { startupRefused = true; }
            }
            if (first is null)
            {
                HasPlan = false;
                Banner = BannerView.Heads(Strings.Get("StartupPreviewUnavailable"));
                return;
            }
            Plan = lines;
            PlanMode = first.DryRun ? Strings.Get("PlanModeDryRun") : "";
            HasPlan = true;
            Banner = startupRefused ? BannerView.Heads(Strings.Get("StartupPreviewUnavailable"))
                : Services.Engine.Connection == EngineConnection.Simulated ? BannerView.Note(Strings.Get("PlanSimulated"))
                : halted ? BannerView.Heads(Strings.Get("PlanHalted")) : BannerView.Good(Strings.Get("PlanReal"));
            if (!halted) await OfferConfirmAsync(catalogPlan, revocations);
        }
        catch (EngineNotDryRunException)
        {
            HasPlan = false;
            Banner = BannerView.Problem(Strings.Get("PlanNotDryRun"));
        }
        catch (EngineUnavailableException)
        {
            HasPlan = false;
            Banner = BannerView.Heads(Strings.Get("EngineUnavailable"));
        }
        finally
        {
            Busy = false;
            Raise(nameof(EngineLabel));
        }
    }

    private static PlanLine Line(PlanEntry e, string title) => new(title, Strings.Get("Disposition_" + e.Disposition),
        e.Reason == Revifox.Ipc.Contracts.RefusalReasons.OtherAccountSetting ? Strings.Get("ReviewOtherAccountReason") : e.Reason,
        [.. e.Changes.Select(c => (c.Current is { } cur ? Fmt.S("ChangeFromToFormat", c.Description, cur, c.Target) : Fmt.S("ChangeToFormat", c.Description, c.Target))
            + (c.ChangeId is { } id ? " " + Fmt.S("ChangeIdFormat", id) : ""))]);

    public async Task PlanSafeFixesAsync()
    {
        if (Busy) return;
        if (Services.DiagnosisOnly || PortableDiagnosisOnly)
        {
            Plan = [];
            HasPlan = false;
            ClearConfirm();
            Banner = BannerView.Note(Strings.Get(Services.DiagnosisOnly ? "ReviewDiagnosisOnlyNote" : "ReviewPortableNote"));
            return;
        }
        Busy = true;
        Banner = null;
        ClearConfirm();
        var revocations = _revocations;
        try
        {
            var findings = Services.Data.LoadFindings();
            var metrics = new List<WireMetricKind>();
            var seen = new HashSet<WireMetricKind>();
            foreach (var f in findings.Findings)
            {
                if (f.Actionability != FindingActionability.Actionable || f.Suppressed || f.PolicyControlled || string.IsNullOrEmpty(f.MetricItCanMove))
                    continue;
                if (Enum.TryParse<WireMetricKind>(f.MetricItCanMove, ignoreCase: false, out var kind) && Enum.IsDefined(kind) && seen.Add(kind))
                    metrics.Add(kind);
            }

            var result = await Services.Engine.PlanSafeFixesAsync("safe-" + Guid.NewGuid().ToString("N"), metrics, CancellationToken.None);
            PlanMode = result.DryRun ? Strings.Get("PlanModeDryRun") : "";

            if (result.ManagedPcBanner && result.Recommended.Count == 0)
            {
                Plan = [];
                HasPlan = false;
                Banner = BannerView.Heads(Strings.Get("SafePlanManaged"));
                return;
            }
            if (result.HealthyPcRuleApplied && result.Recommended.Count == 0)
            {
                Plan = [];
                HasPlan = false;
                Banner = BannerView.Good(Strings.Get("SafePlanHealthy"));
                return;
            }
            if (result.Plan is null || result.Plan.Entries.Count == 0)
            {
                Plan = [];
                HasPlan = false;
                Banner = BannerView.Note(Strings.Get("SafePlanNoneEligible"));
                return;
            }

            var titles = result.Recommended.ToDictionary(r => r.EntryId, r => r.Title, StringComparer.Ordinal);
            var planned = result.Plan.Entries.Select(e => (e, Line(e, titles.TryGetValue(e.EntryId, out var t) ? t : (_byId.TryGetValue(e.EntryId, out var o) ? o.Title : e.EntryId)))).ToList();
            Plan = [.. planned.Select(p => p.Item2)];
            HasPlan = true;
            Banner = Services.Engine.Connection == EngineConnection.Simulated
                ? BannerView.Note(Strings.Get("PlanSimulated"))
                : result.Plan.Halted ? BannerView.Heads(Strings.Get("PlanHalted")) : BannerView.Good(Strings.Get("PlanReal"));
            if (!result.Plan.Halted) await OfferConfirmAsync(planned, revocations);
        }
        catch (EngineNotDryRunException)
        {
            HasPlan = false;
            Banner = BannerView.Problem(Strings.Get("PlanNotDryRun"));
        }
        catch (EngineUnavailableException)
        {
            HasPlan = false;
            Banner = BannerView.Heads(Strings.Get("EngineUnavailable"));
        }
        finally
        {
            Busy = false;
            Raise(nameof(EngineLabel));
        }
    }
}
