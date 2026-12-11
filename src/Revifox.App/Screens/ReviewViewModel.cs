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
    private bool _busy, _hasPlan, _hasApplied, _catalogAvailable = true;
    private IReadOnlyList<PlanLine> _plan = [];
    private string _planMode = "";
    private readonly ObservableCollection<ApprovalItem> _items = [];
    private Dictionary<string, FixOption> _byId = [];
    private readonly Dictionary<string, StartupSelection> _startup = new(StringComparer.Ordinal);
    private readonly ObservableCollection<ApprovalItem> _confirm = [];
    private readonly Dictionary<string, PlanEntry> _confirmedEntries = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PlanLine> _confirmedLines = new(StringComparer.Ordinal);
    // P8-I02: bumped by every selection change, so anything planned before it can no longer be offered or applied.
    private int _generation;
    private UserIntentProfileV1? _planIntent;
    private bool _stopRequested, _canStop;
    private bool _engineLive;
    private int _revocations;

    public ReviewViewModel(AppServices s) : base(s)
    {
        s.ApplyRevoked += () => { _revocations++; ClearConfirm(); EngineLive = false; };
        PlanCommand = new RelayCommand(_ => _ = PlanAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly && _items.Any(i => i.IsChecked));
        PlanSafeFixesCommand = new RelayCommand(_ => _ = PlanSafeFixesAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly);
        ApplyCommand = new RelayCommand(_ => _ = ApplyAsync(), _ => !Busy && !Services.DiagnosisOnly && !PortableDiagnosisOnly && _confirm.Any(i => i.IsChecked) && (!NeedsAcceptance || WarningAccepted));
        StopCommand = new RelayCommand(_ => { _stopRequested = true; CanStop = false; }, _ => CanStop);
        ViewResultsCommand = new RelayCommand(_ => Services.Navigate("results"));
        ViewChangesCommand = new RelayCommand(_ => Services.Navigate("changes"));
        UndoRunCommand = new RelayCommand(_ => { UndoRequested = true; Services.PendingRunUndo = _runId; Services.Navigate("changes"); });
    }

    private string? _runId;
    public RelayCommand UndoRunCommand { get; }
    /// <summary>The user went from this outcome to undo it; Home shows the Undo step.</summary>
    public bool UndoRequested { get => _undoRequested; set => Set(ref _undoRequested, value); }
    private bool _undoRequested;
    public bool CanUndoRun => HasApplied && _runId is not null;

    // Home owns this model and reloads it only when the user starts a new optimization, so a mode switch never discards a plan or a denied confirmation.
    protected override void OnModeChanged() { }

    /// <summary>Ticks exactly the rows the user chose on Home.</summary>
    public void Select(IReadOnlySet<string> keys)
    {
        foreach (var item in _items) item.IsChecked = item.Id is { } id && keys.Contains(id);
    }

    /// <summary>
    /// Goes straight to the engine's protected confirmation when there is nothing left to ask here: exactly the chosen changes were planned, each is
    /// reversible and none carries a warning. Otherwise the plan stays on screen for the user. Never accepts a warning for the user.
    /// </summary>
    public async Task ApplyIfNothingToAskAsync(IReadOnlySet<string> chosen)
    {
        if (!chosen.SetEquals(_confirmedEntries.Keys) || !_confirmedEntries.Values.All(e => e is { Untested: false, OutOfSupport: false, Reversibility: WireReversibility.Reversible })) return;
        foreach (var item in _confirm) item.IsChecked = true;
        await ApplyAsync();
    }

    /// <summary>Drops a plan that no longer matches the selection. Work already in flight sees the new generation and stops.</summary>
    public void Discard()
    {
        _generation++;
        ClearConfirm();
        if (Busy) return;
        Plan = [];
        HasPlan = HasApplied = UndoRequested = false;
        Banner = null;
    }

    /// <summary>Fired after each transaction with the keys of the changes that were made, so they cannot be sent twice.</summary>
    public event Action<IReadOnlySet<string>>? Applied;

    public RelayCommand StopCommand { get; }
    /// <summary>True while a further transaction is still waiting to be sent. The one in flight is never interrupted.</summary>
    public bool CanStop { get => _canStop; private set { if (Set(ref _canStop, value)) StopCommand.Changed(); } }

    private int BeginPlan()
    {
        _planIntent = Services.Settings.Optimization;
        return _generation;
    }

    // The intent record is replaced on every change, so a different instance means protection or priorities moved.
    private bool Stale(int generation) => _retired || generation != _generation || !ReferenceEquals(_planIntent, Services.Settings.Optimization);

    /// <summary>The window that owned this was replaced: nothing more is sent from it. What was already sent is the engine's and shows in History.</summary>
    public override void Dispose()
    {
        _retired = true;
        base.Dispose();
    }

    private bool _retired;

    private enum Outcome { Done, Satisfied, NotMade, Partial, Unknown }

    // "Executed" only says the engine attempted the entry; what happened is in each operation's journal state.
    private static Outcome OutcomeOf(PlanEntry e)
    {
        if (e.Disposition != WireDisposition.Executed) return Outcome.NotMade;
        if (e.Changes.Count == 0 || e.Changes.Any(c => c.State is not (WireChangeState.Verified or WireChangeState.NotApplied or WireChangeState.Reverted or WireChangeState.RolledBack or WireChangeState.Planned)))
            return Outcome.Unknown;
        var kept = e.Changes.Count(c => c.State == WireChangeState.Verified);
        var already = e.Changes.Count(c => c.State == WireChangeState.NotApplied && c.Note == "already in desired state");
        if (kept + already == e.Changes.Count) return kept > 0 ? Outcome.Done : Outcome.Satisfied;
        return kept > 0 ? Outcome.Partial : Outcome.NotMade;
    }

    private bool IsProtected(string entryId, string? token) => Services.Settings.Optimization.IsProtected(entryId, token);

    private void Superseded()
    {
        ClearConfirm();
        Plan = [];
        HasPlan = false;
        Banner = BannerView.Heads(Strings.Get("PlanSuperseded"));
    }

    public RelayCommand ApplyCommand { get; }
    public RelayCommand ViewResultsCommand { get; }
    public RelayCommand ViewChangesCommand { get; }
    public bool HasApplied { get => _hasApplied; private set { if (Set(ref _hasApplied, value)) Raise(nameof(CanUndoRun)); } }
    public bool PortableDiagnosisOnly => Services.Engine.IsDiagnosisOnly;
    public ObservableCollection<ApprovalItem> ConfirmItems => _confirm;
    public bool HasConfirm => _confirm.Count > 0;
    public bool EngineLive { get => _engineLive; private set { if (Set(ref _engineLive, value)) { Raise(nameof(EngineLabel)); Raise(nameof(ModeNote)); Raise(nameof(ChecklistIntro)); } } }
    public string ModeNote => Strings.Get(Services.DiagnosisOnly ? "ReviewDiagnosisOnlyNote" : PortableDiagnosisOnly ? Services.PortableNoteKey ?? "ReviewPortableNote" : EngineLive ? "ReviewLiveNote" : "ReviewDryRunNote");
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
        _confirmedLines.Clear();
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

    private static string ConfirmationKey(PlanEntry entry) => entry.Startup is { } startup ? "startup:" + startup.Token : entry.EntryId;

    private IEnumerable<PlanEntry> TickedWarned() => _confirm.Where(i => i.IsChecked && i.Id is not null).Select(i => _confirmedEntries[i.Id!]).Where(e => e.Untested || e.OutOfSupport);

    public bool NeedsAcceptance => TickedWarned().Any();
    public string WarningText => string.Join(" ", TickedWarned().Select(WarningOf).Distinct(StringComparer.Ordinal));
    private bool _warningAccepted;
    public bool WarningAccepted { get => _warningAccepted; set { if (Set(ref _warningAccepted, value)) ApplyCommand.Changed(); } }

    private async Task OfferConfirmAsync(IEnumerable<(PlanEntry Entry, PlanLine Line)> planned, int revocations, int generation)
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
        if (Stale(generation)) { Superseded(); return; }
        EngineLive = live && !Services.ApplySuppressed && revocations == _revocations;
        if (!EngineLive) return;
        foreach (var (e, line) in planned)
        {
            if (!RequestValidator.IsDigest(e.Digest) || e.Disposition != WireDisposition.Planned || e.Tier is not { } tier || e.Reversibility is not { } rev) continue;
            var warning = WarningOf(e);
            var item = new ApprovalItem(line.Title, (warning.Length > 0 ? warning + " " : "") + string.Join(" ", line.Changes), rev switch { WireReversibility.Reversible => ReversibilityClass.Reversible, WireReversibility.PartlyReversible => ReversibilityClass.PartlyReversible, _ => ReversibilityClass.NotReversible },
                tier == WireTier.Safe ? ActionTier.Safe : ActionTier.NeedsOk, isChecked: tier == WireTier.Safe && warning.Length == 0, id: ConfirmationKey(e));
            if (IsProtected(e.EntryId, e.Startup?.Token) || !_confirmedEntries.TryAdd(item.Id!, e)) continue;
            _confirmedLines[item.Id!] = line;
            item.PropertyChanged += OnConfirmChanged;
            _confirm.Add(item);
        }
        Raise(nameof(HasConfirm));
        ApplyCommand.Changed();
    }

    private enum Halt { None, Partial, Denied, Unavailable, Expired, PreviewChanged, Recovery, NotLive, Unknown, Changed, Requested }

    /// <summary>
    /// One press can be several separately approved transactions. Each outcome is kept as it happens: a later refusal never hides, repeats or
    /// rolls back what an earlier one did.
    /// </summary>
    public async Task ApplyAsync()
    {
        var ticked = _confirm.Where(i => i.IsChecked && i.Id is not null).ToList();
        if (ticked.Count == 0 || Busy || Services.DiagnosisOnly || PortableDiagnosisOnly || Services.ApplySuppressed
            || (NeedsAcceptance && !WarningAccepted)) return;
        var generation = _generation;
        if (Stale(generation)) { Superseded(); return; }
        var entries = ticked.Select(i => _confirmedEntries[i.Id!]).ToList();
        var titles = ticked.ToDictionary(i => i.Id!, i => i.Title, StringComparer.Ordinal);
        var earlier = new Dictionary<string, PlanLine>(_confirmedLines, StringComparer.Ordinal);
        var revocations = _revocations;
        var done = new HashSet<string>(StringComparer.Ordinal); // finished: never sent again
        var changed = 0;
        var reported = new HashSet<string>(StringComparer.Ordinal);
        var outcome = new List<PlanLine>();
        var halt = Halt.None;
        // The wire binds each catalog entry ID once per batch. Keep ordinary changes together
        // and send each discovered registration in its own protected transaction.
        var groups = entries.GroupBy(e => e.Startup).Select(g => (g.Key, Entries: g.ToList())).ToList();
        var next = 0;
        // One press, one run: the engine records which of these it really executes, so they can be undone together.
        // A press too big to declare in one request is applied without a run.
        var declared = entries.Select(e => new RunItem { EntryId = e.EntryId, Token = e.Startup?.GamePath is null ? e.Startup?.Token : null, Path = e.Startup?.GamePath }).ToList();
        var run = declared.Count <= IpcLimits.MaxRunItems && declared.Sum(i => i.EntryId.Length + (i.Token?.Length ?? 0) + (i.Path?.Length ?? 0)) <= 16_000
            ? new RunDeclaration { Items = declared } : null;
        _runId = null;
        UndoRequested = false;
        Raise(nameof(CanUndoRun));
        _stopRequested = false;
        Busy = true;
        Banner = null;
        try
        {
            for (; next < groups.Count && halt == Halt.None; next++)
            {
                var (startup, group) = groups[next];
                if (Services.ApplySuppressed || revocations != _revocations || Stale(generation) || group.Any(e => IsProtected(e.EntryId, startup?.Token))) { halt = Halt.Changed; break; }
                if (_stopRequested) { halt = Halt.Requested; break; }
                CanStop = next < groups.Count - 1;
                var batch = "apply-" + Guid.NewGuid().ToString("N");
                var digests = group.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList();
                var accepted = group.Where(e => e.Untested || e.OutOfSupport).Select(e => e.EntryId).ToList();
                var approved = group.Where(e => e.Tier == WireTier.NeedsOk).Select(e => e.EntryId).ToList();
                PlanResult r;
                try { r = await Services.Engine.ApplyAsync(batch, digests, approved, accepted, CancellationToken.None, startup, run); }
                catch (EngineNotLiveException) { EngineLive = false; halt = Halt.NotLive; break; }
                catch (EngineUnavailableException ex)
                {
                    // Only these four are refusals the host makes before writing. Anything else may have happened half way.
                    halt = ex.Code switch { ErrorCode.ConsentDenied => Halt.Denied, ErrorCode.ConsentUnavailable => Halt.Unavailable, ErrorCode.ConsentExpired => Halt.Expired, ErrorCode.PreviewChanged => Halt.PreviewChanged, ErrorCode.UnresolvedRecovery => Halt.Recovery, _ => Halt.Unknown };
                    break;
                }
                _runId ??= r.RunId;
                Raise(nameof(CanUndoRun));
                run = r.RunId is { } id ? new RunDeclaration { RunId = id } : null;
                var spent = new HashSet<string>(StringComparer.Ordinal);
                var incomplete = r.Halted;
                foreach (var e in r.Entries)
                {
                    var key = ConfirmationKey(e with { Startup = startup });
                    reported.Add(key);
                    var result = OutcomeOf(e);
                    var line = Line(e, titles.GetValueOrDefault(key, e.EntryId));
                    outcome.Add(e.Disposition == WireDisposition.Executed ? line with { Disposition = Strings.Get("Outcome_" + result) } : line);
                    if (result is Outcome.Done or Outcome.Satisfied) spent.Add(key);
                    else incomplete = true;
                    if (result == Outcome.Done) changed++;
                    if (result is Outcome.Done or Outcome.Partial or Outcome.Unknown) HasApplied = true;
                }
                Plan = [.. outcome];
                PlanMode = Strings.Get("PlanModeApplied");
                HasPlan = true;
                if (spent.Count > 0)
                {
                    done.UnionWith(spent);
                    Applied?.Invoke(spent);
                }
                if (incomplete) halt = Halt.Partial;
            }

            if (halt != Halt.None && outcome.Count > 0)
            {
                // Say what happened to the ones the engine did not answer for.
                for (var g = next; g < groups.Count; g++)
                    foreach (var e in groups[g].Entries)
                    {
                        var key = ConfirmationKey(e with { Startup = groups[g].Key });
                        if (reported.Contains(key)) continue;
                        var state = g > next ? "NotStarted" : halt switch { Halt.Denied => "Declined", Halt.PreviewChanged => "Changed", Halt.Unknown => "Unknown", _ => "NotStarted" };
                        outcome.Add(new PlanLine(titles[key], Strings.Get("Outcome_" + state), "", []));
                    }
                Plan = [.. outcome];
            }
            Banner = Summary(halt, changed, ticked.Count);
        }
        finally
        {
            var keep = halt is Halt.Denied or Halt.Requested && !Services.ApplySuppressed && revocations == _revocations && !Stale(generation);
            if (keep) Forget(done);
            else ClearConfirm();
            CanStop = false;
            Busy = false;
            Raise(nameof(EngineLabel));
        }
        if (halt == Halt.PreviewChanged && !Stale(generation) && !Services.ApplySuppressed)
            await ShowChangedPlanAsync(titles.Keys.Where(k => !done.Contains(k)).ToHashSet(StringComparer.Ordinal), earlier, done.Count > 0 ? outcome.Where(l => l.Changes.Count > 0).ToList() : [], Banner);
    }

    private static BannerView Summary(Halt halt, int made, int chosen)
    {
        if (halt == Halt.None) return BannerView.Good(Strings.Get(made > 0 ? "ApplyDone" : "ApplySatisfied"));
        if (made > 0) return BannerView.Heads(Fmt.S("ApplySomeDoneFormat", made, chosen) + " " + Strings.Get("ApplyRest_" + halt));
        var text = Strings.Get(halt switch
        {
            Halt.Denied => "ApplyConsentDenied", Halt.Unavailable => "ApplyConsentUnavailable", Halt.Expired => "ApplyConsentExpired", Halt.PreviewChanged => "ApplyPreviewChanged", Halt.Recovery => "ApplyBlockedUnresolvedRecovery",
            Halt.NotLive => "ApplyNotLive", Halt.Unknown => "ApplyUnknown", Halt.Changed => "ApplySuperseded", Halt.Requested => "ApplyStopped", _ => "ApplyPartial",
        });
        return halt == Halt.NotLive ? BannerView.Problem(text) : BannerView.Heads(text);
    }

    private void Forget(IReadOnlySet<string> keys)
    {
        foreach (var item in _confirm.Where(i => keys.Contains(i.Id!)).ToList())
        {
            item.PropertyChanged -= OnConfirmChanged;
            _confirm.Remove(item);
            _confirmedEntries.Remove(item.Id!);
            _confirmedLines.Remove(item.Id!);
        }
        Raise(nameof(HasConfirm));
        AcceptanceChanged();
    }

    /// <summary>The plan moved under the user: preview what is left again, say what is different, and tick nothing for them.</summary>
    private async Task ShowChangedPlanAsync(IReadOnlySet<string> remaining, IReadOnlyDictionary<string, PlanLine> earlier, IReadOnlyList<PlanLine> made, BannerView? summary)
    {
        Select(remaining);
        await PlanAsync();
        if (!HasPlan) { Plan = made; HasPlan = made.Count > 0; return; }
        static string What(PlanLine l) => string.Join(" ", l.Changes);
        PlanLine Compared(PlanLine l) => _confirmedLines.FirstOrDefault(p => ReferenceEquals(p.Value, l)).Key is { } key && earlier.TryGetValue(key, out var was) && What(was) != What(l)
            ? l with { Changes = [.. l.Changes, Fmt.S("PlanWasFormat", What(was))] } : l;
        Plan = [.. made, .. Plan.Select(Compared)];
        foreach (var item in _confirm) item.IsChecked = false;
        Banner = summary;
    }

    public override string Key => "review";
    public override string Title => Strings.Get("NavReview");
    public override SymbolRegular Symbol => SymbolRegular.TaskListSquareLtr24;

    public RelayCommand PlanCommand { get; }
    public RelayCommand PlanSafeFixesCommand { get; }
    public ObservableCollection<ApprovalItem> Items => _items;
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
        // A protected entry is not offered here at all, so no path (Library, import, startup list) can put it into a plan.
        var kept = Services.Settings.Optimization.ProtectedEntryIds;
        var options = m.Options.Where(o => !kept.Contains(o.EntryId)).ToList();
        _byId = options.ToDictionary(o => o.EntryId);
        foreach (var old in _items) old.PropertyChanged -= OnItemChanged;
        _items.Clear();
        _startup.Clear();
        var handoff = Services.PendingReview;
        Services.PendingReview = null;
        var ticked = handoff?.EntryIds.ToHashSet(StringComparer.Ordinal) ?? [];
        bool PreTick(FixOption o) => handoff?.PreTick == true && o.Reversibility == ReversibilityClass.Reversible && ticked.Contains(o.EntryId);
        string Detail(string body, string entry) => IsAdvanced ? body + " " + Fmt.S("ReviewEntryFormat", entry) : body;
        var rows = new List<(int Order, ApprovalItem Item)>();
        foreach (var o in options)
            rows.Add((CategoryOrder(o.Category), new ApprovalItem(o.Title, Detail(o.Body, o.EntryId) + AvailabilityNote(o), o.Reversibility, o.Tier, isChecked: PreTick(o), id: o.EntryId, group: Strings.Get("ReviewGroup_" + o.Category))));
        foreach (var pick in handoff?.Startup ?? [])
        {
            if (IsProtected(pick.Selection.EntryId, pick.Selection.Token)) continue;
            var key = "startup:" + pick.Selection.Token;
            if (_startup.ContainsKey(key)) continue;
            _startup[key] = pick.Selection;
            rows.Add((CategoryOrder(pick.Selection.GamePath is null ? FixCategory.Startup : FixCategory.Gaming), new ApprovalItem(pick.Selection.GamePath is null ? Fmt.S("ItemStartupTitle", Fmt.Name(pick.Title)) : Fmt.Name(pick.Title), Detail(Strings.Get(pick.Selection.GamePath is null ? "ItemStartupBody" : "ItemGameBody"), pick.Selection.EntryId + " / " + (pick.Selection.GamePath ?? pick.Selection.Token)),
                ReversibilityClass.Reversible, ActionTier.NeedsOk, isChecked: true, id: key, group: Strings.Get("ReviewGroup_" + (pick.Selection.GamePath is null ? FixCategory.Startup : FixCategory.Gaming)))));
        }
        foreach (var (_, item) in rows.OrderBy(r => r.Order)) { item.PropertyChanged += OnItemChanged; _items.Add(item); }
        HasPlan = false; HasApplied = false; Plan = [];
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
        var generation = BeginPlan();
        try
        {
            var lines = new List<PlanLine>();
            var catalogPlan = new List<(PlanEntry, PlanLine)>();
            PlanResult? first = null;
            var halted = false;
            if (chosen.Count > 0)
            {
                var result = await Services.Engine.PlanAsync("ui-" + Guid.NewGuid().ToString("N"), chosen, chosen, CancellationToken.None);
                if (Stale(generation)) { Superseded(); return; }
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
                    if (Stale(generation)) { Superseded(); return; }
                    first ??= result;
                    halted |= result.Halted;
                    var startupPlan = result.Entries.Select((e, n) => (e, Line(e, n < picks.Count ? picks[n].Title : e.EntryId))).ToList();
                    lines.AddRange(startupPlan.Select(p => p.Item2));
                    catalogPlan.AddRange(startupPlan.Where(p => p.e.Startup is not null));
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
            if (!halted) await OfferConfirmAsync(catalogPlan, revocations, generation);
        }
        catch (EngineNotDryRunException)
        {
            HasPlan = false;
            Banner = BannerView.Problem(Strings.Get("PlanNotDryRun"));
        }
        catch (EngineUnavailableException ex)
        {
            HasPlan = false;
            Banner = BannerView.Heads(Strings.Get(ex.TextKey));
        }
        finally
        {
            Busy = false;
            Raise(nameof(EngineLabel));
        }
    }

    private static string Said(string description) => Revifox.Core.EngineText.Parse(description) is null ? description : Fmt.EngineDetail(description);

    private static PlanLine Line(PlanEntry e, string title) => new(title, Strings.Get("Disposition_" + e.Disposition),
        e.Reason == Revifox.Ipc.Contracts.RefusalReasons.OtherAccountSetting ? Strings.Get("ReviewOtherAccountReason") : Fmt.EngineDetail(e.Reason),
        [.. e.Changes.Select(c => (c.Current is { } cur ? Fmt.S("ChangeFromToFormat", Said(c.Description), cur, c.Target) : Fmt.S("ChangeToFormat", Said(c.Description), c.Target))
            + (c.ChangeId is { } id ? " " + Fmt.S("ChangeIdFormat", id) : ""))]);

    public async Task PlanSafeFixesAsync()
    {
        if (Busy) return;
        if (Services.DiagnosisOnly || PortableDiagnosisOnly)
        {
            Plan = [];
            HasPlan = false;
            ClearConfirm();
            Banner = BannerView.Note(Strings.Get(Services.DiagnosisOnly ? "ReviewDiagnosisOnlyNote" : Services.PortableNoteKey ?? "ReviewPortableNote"));
            return;
        }
        Busy = true;
        Banner = null;
        ClearConfirm();
        var revocations = _revocations;
        var generation = BeginPlan();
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
            if (Stale(generation)) { Superseded(); return; }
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

            var titles = result.Recommended.ToDictionary(r => r.EntryId, r => Resources.CatalogText.Title(r.EntryId, r.Title), StringComparer.Ordinal);
            var planned = result.Plan.Entries.Select(e => (e, Line(e, titles.TryGetValue(e.EntryId, out var t) ? t : (_byId.TryGetValue(e.EntryId, out var o) ? o.Title : e.EntryId)))).ToList();
            Plan = [.. planned.Select(p => p.Item2)];
            HasPlan = true;
            Banner = Services.Engine.Connection == EngineConnection.Simulated
                ? BannerView.Note(Strings.Get("PlanSimulated"))
                : result.Plan.Halted ? BannerView.Heads(Strings.Get("PlanHalted")) : BannerView.Good(Strings.Get("PlanReal"));
            if (!result.Plan.Halted) await OfferConfirmAsync(planned, revocations, generation);
        }
        catch (EngineNotDryRunException)
        {
            HasPlan = false;
            Banner = BannerView.Problem(Strings.Get("PlanNotDryRun"));
        }
        catch (EngineUnavailableException ex)
        {
            HasPlan = false;
            Banner = BannerView.Heads(Strings.Get(ex.TextKey));
        }
        finally
        {
            Busy = false;
            Raise(nameof(EngineLabel));
        }
    }
}
