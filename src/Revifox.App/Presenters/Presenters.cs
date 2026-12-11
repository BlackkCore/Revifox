using System.Globalization;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.Core;

namespace Revifox.App.Presenters;

/// <summary>Number and resource-key helpers shared by the presenters. Text always comes from resources in the current UI culture.</summary>
public static class Fmt
{
    public static string Num(double v, string format = "0") => v.ToString(format, CultureInfo.CurrentCulture);

    public static string S(string key, params object[] args) => string.Format(CultureInfo.CurrentCulture, Strings.Get(key), args);

    /// <summary>Resource-name form of a dotted id: dots and dashes become underscores.</summary>
    public static string Key(string id) => id.Replace('.', '_').Replace('-', '_');

    /// <summary>
    /// A program, driver or update name inside right-to-left text: wrapped as a left-to-right run so "Example Tool 2.0" keeps its own order and digits.
    /// Left-to-right languages get the name unchanged.
    /// </summary>
    // WPF ignores the embedding marks when it orders text, so a mark also goes either side of every ASCII space, digit and sign;
    // without them "Tool 2.0" inside a Persian sentence shows as "2.0 Tool". Culture-aware search ignores the marks.
    public static string Name(string name) => CultureInfo.CurrentUICulture.TextInfo.IsRightToLeft
        ? "\u202A\u200E" + System.Text.RegularExpressions.Regex.Replace(name, @"[ -@\[-`{-~]", "\u200E$0\u200E") + "\u200E\u202C"
        : name;

    /// <summary>
    /// What the engine reported, in the UI language. A known outcome is read back from its canonical wording (values stay verbatim, isolated);
    /// anything else (a Windows error, a technical reason) is kept exactly and labelled as technical detail where the UI is not English.
    /// </summary>
    public static string EngineDetail(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        if (Revifox.Core.EngineText.Parse(text) is not { } parts) return S("EngineDetailFormat", Name(text));
        return string.Concat(parts.Select((part, i) =>
        {
            var sentence = Strings.Get("Engine_" + part.Key);
            if (part.Args.Count > 0)
                sentence = string.Format(CultureInfo.CurrentUICulture, sentence, [.. part.Args.Select(a => (object)(Revifox.Core.EngineText.Parse(a) is null ? Name(a) : EngineDetail(a)))]);
            // An appended sentence keeps the leading space it has in the engine's wording; resource readers may trim it.
            return i == 0 || sentence.StartsWith(' ') ? sentence : " " + sentence;
        }));
    }

    /// <summary>Why a startup item can or cannot be picked: the typed state in the UI language, with the engine's wording as detail.</summary>
    public static string ManualReason(Revifox.CatalogView.StartupCatalogDecision decision) => S("StartupBlock_" + decision.ManualAvailability, Name(decision.ManualReason));

    public static bool Has(string key)
    {
        try { return Strings.Get(key).Length > 0; }
        catch (InvalidOperationException) { return false; }
    }
}

/// <summary>What the screens take from a scan: measured values, a word per area and the reason for anything not measured. Never a score.</summary>
public static class ScorePresenter
{
    public static string BasisShort(HealthScoreResult r) => Fmt.S("BasisShortFormat", r.BasedOn, HealthScoreModel.SubScoreCount);

    /// <summary>Each area: "needs a look" only when a finding names it, never from the uncalibrated sub-score.</summary>
    public static IReadOnlyList<PartStatusRow> Status(HealthScoreResult r, IReadOnlyList<Finding> findings) =>
        [.. r.SubScores.Select(s =>
        {
            var k = s.Score is null ? PartStatus.NotMeasured : NeedsLook(findings, s.Kind) ? PartStatus.NeedsLook : PartStatus.Measured;
            return new PartStatusRow(Strings.Get("Score" + s.Kind), Strings.Get("PartStatus_" + k), k);
        })];

    public static bool NeedsLook(IReadOnlyList<Finding> findings, HealthScoreKind kind) => findings.Any(f => f.Severity != FindingSeverity.Info && f.MetricItCanMove == kind.ToString());

    public static IReadOnlyList<GapView> Gaps(HealthScoreResult r) =>
        [.. r.SubScores.Where(s => s.Score is null).Select(s => new GapView(Strings.Get("Score" + s.Kind), Strings.Get("Gap" + s.Kind)))];

    public static IReadOnlyList<TileView> Tiles(IReadOnlyList<MetricFact> metrics) =>
        [.. metrics.Select(m =>
        {
            var (label, unit, format) = m.Key switch
            {
                MetricKeys.BootSeconds => (Strings.Get("TileBoot"), Strings.Get("UnitSeconds"), "0"),
                MetricKeys.FreePercent => (Strings.Get("TileFreeSpacePercent"), Strings.Get("UnitPercent"), "0"),
                MetricKeys.LatencyMs => (Strings.Get("TileLatency"), Strings.Get("UnitMs"), "0.#"),
                MetricKeys.StartupItems => (Strings.Get("TileStartup"), Strings.Get("UnitItems"), "0"),
                MetricKeys.InstalledApps => (Strings.Get("TileApps"), Strings.Get("UnitItems"), "0"),
                MetricKeys.MemoryCommit => (Strings.Get("TileMemoryCommit"), Strings.Get("UnitPercent"), "0"),
                _ => throw new ArgumentOutOfRangeException(nameof(metrics), m.Key, "Unknown metric key."),
            };
            var spread = m.Spread is { } sp && sp > 0 ? Fmt.S("SpreadFormat", Fmt.Num(sp, format), unit) : null;
            return new TileView(label, Fmt.Num(m.Value, format), unit, spread, Present.Evidence(m.Basis));
        })];
}

/// <summary>Maps a Core <see cref="Finding"/> to plain words. Ids, kinds and fact keys are fixed vocabularies; a missing resource is a bug the coverage test catches.</summary>
public static class FindingPresenter
{
    public sealed record Text(string Title, string Body, IReadOnlyList<string> FactLines);

    // The numbers each sentence uses, in order, by fact key. A fact the finding did not carry shows as an em dash instead of shifting the others.
    private static readonly Dictionary<string, string[]> BodyArgs = new(StringComparer.Ordinal)
    {
        ["startup.count.high"] = ["startup.count", "startup.baseline"],
        ["apps.count.high"] = ["apps.count", "apps.notable"],
        ["storage.freespace.low"] = ["storage.freePercent", "storage.freeHealthyPercent"],
        ["storage.latency.high"] = ["storage.latencyMs", "storage.latencyHealthyMs"],
        ["memory.pressure.elevated"] = ["memory.commitRatio"],
        ["memory.pressure.high"] = ["memory.commitRatio"],
        ["boot.slow"] = ["boot.seconds"],
        ["hardware.hdd.system-drive"] = ["storage.latencyMs"],
        ["hardware.ram.low"] = ["memory.commitRatio"],
        ["hardware.battery.wear"] = ["battery.wearPercent"],
        ["hardware.drive.wear"] = ["drive.wearPercentUsed"],
        ["timeline.step.change"] = ["step.beforeMedian", "step.afterMedian", "step.delta"],
    };

    public static bool IsKnown(string id) => Fmt.Has("FT_" + Fmt.Key(id) + "_T");

    public static Text For(Finding f)
    {
        var key = Fmt.Key(f.Id);
        var args = (BodyArgs.GetValueOrDefault(f.Id) ?? []).Select(k => f.Facts.FirstOrDefault(x => x.Key == k) is { Number: { } n } ? ValueText(k, n) : "—").ToArray<object>();
        var title = Fmt.Has("FT_" + key + "_T") ? Strings.Get("FT_" + key + "_T") : Strings.Get("FK_" + f.Kind + "_T");
        var body = Fmt.Has("FT_" + key + "_B") ? string.Format(CultureInfo.CurrentCulture, Strings.Get("FT_" + key + "_B"), args) : Strings.Get("FK_" + f.Kind + "_B");
        // The startup sub-score is an input to the rule, not something measured on this PC.
        return new Text(title, body, [.. f.Facts.Where(x => x.Key != "boot.score").Select(FactLine)]);
    }

    private static string ValueText(string key, double n) => key switch
    {
        "memory.commitRatio" => Fmt.Num(n * 100),
        "step.delta" => Fmt.Num(Math.Abs(n)),
        _ => Fmt.Num(n, n % 1 == 0 ? "0" : "0.#"),
    };

    public static string FactLine(FindingFact f)
    {
        var key = "Fact_" + Fmt.Key(f.Key);
        var label = Fmt.Has(key) ? Strings.Get(key) : f.Key;
        if (f.Number is { } n) return $"{label}: {ValueText(f.Key, n)}{(f.Key == "memory.commitRatio" ? "%" : f.Unit is { Length: > 0 } u ? " " + UnitText(u) : "")}";
        var tag = "FactTag_" + Fmt.Key(f.Text ?? "");
        return $"{label}: {(Fmt.Has(tag) ? Strings.Get(tag) : f.Text)}";
    }

    private static string UnitText(string unit) => unit switch { "s" => Strings.Get("UnitSeconds"), "ms" => Strings.Get("UnitMs"), _ => unit };

    public static ChipSpec? Cause(Finding f) => f.Cause is { } c ? Present.Cause(c) : null;

    public static string? CauseText(Finding f) => f.Cause is { } c ? Strings.Get("CauseText_" + c) : null;

    public static FindingView View(Finding f, bool advanced)
    {
        var t = For(f);
        return new FindingView(Present.Severity(f.Severity), t.Title, t.Body, Present.Evidence(f.Basis),
            f.PolicyControlled ? Present.PolicyControlled() : Present.Actionability(f.Actionability, ActionTier.NeedsOk), Cause(f), CauseText(f),
            advanced ? [.. t.FactLines, .. EvidenceLines(f)] : null);
    }

    private static IEnumerable<string> EvidenceLines(Finding f)
    {
        if (f.Label is { } l) yield return Fmt.S("HardwareLabelFormat", Strings.Get("ChipCause" + l.ToString()));
        if (f.MetricItCanMove is { } m && Enum.TryParse<HealthScoreKind>(m, out var kind)) yield return Fmt.S("MetricItCanMoveFormat", Strings.Get("Score" + kind));
        yield return Fmt.S("FindingIdFormat", f.Id);
    }
}

/// <summary>Comparison results (Core) as cards: outcome, confidence and limited baseline are carried over exactly, never upgraded.</summary>
public static class ComparisonPresenter
{
    public static ComparisonView View(ComparisonRow row, bool advanced)
    {
        var r = row.Result;
        var (metricLabel, unit, format) = row.MetricKey switch
        {
            MetricKeys.BootSeconds => (Strings.Get("TileBoot"), Strings.Get("UnitSeconds"), "0"),
            MetricKeys.LatencyMs => (Strings.Get("TileLatency"), Strings.Get("UnitMs"), "0.#"),
            MetricKeys.StartupItems => (Strings.Get("TileStartup"), Strings.Get("UnitItems"), "0"),
            MetricKeys.FreePercent => (Strings.Get("TileFreeSpacePercent"), Strings.Get("UnitPercent"), "0"),
            _ => throw new ArgumentOutOfRangeException(nameof(row), row.MetricKey, "Unknown metric key."),
        };
        var label = string.IsNullOrWhiteSpace(row.FixTitle)
            ? metricLabel
            : Fmt.S("ResultPerFixHeadingFormat", Fmt.Name(row.FixTitle), metricLabel);
        string V(double? v) => v is { } x ? Fmt.S("ValueUnitFormat", Fmt.Num(x, format), unit) : Strings.Get("ValueNotMeasured");
        var delta = r.Delta is { } d
            ? Fmt.S(d < 0 ? "DeltaLowerFormat" : d > 0 ? "DeltaHigherFormat" : "DeltaNone", Fmt.S("ValueUnitFormat", Fmt.Num(Math.Abs(d), format), unit))
            : Strings.Get("DeltaUnknown");
        if (r.Outcome == ComparisonOutcome.NoMeasurableChange) delta = Strings.Get("DeltaNone");
        var notes = new List<string>();
        if (row.AppliedAtUtc is { } at)
            notes.Add(Fmt.S(row.IsReverted ? "ResultAppliedRevertedDateFormat" : "ResultAppliedDateFormat", at.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)));
        if (row.SharedBatchWindow)
            notes.Add(Strings.Get("ResultSharedBatchNote"));
        if (r.Outcome == ComparisonOutcome.NotEnoughData) notes.Add(Strings.Get("NoteNotEnoughData"));
        else if (r.LimitedBaseline) notes.Add(Strings.Get("NoteLimitedBaseline"));
        else if (r.Confidence == ComparisonConfidence.Preliminary) notes.Add(Strings.Get("NotePreliminary"));
        if (advanced) notes.Add(Fmt.S("SamplesFormat", r.BeforeCount, r.AfterCount, r.ExcludedSamples));
        var note = notes.Count > 0 ? string.Join(" ", notes) : null;
        return new ComparisonView(label, Strings.Get("LabelBefore"), V(r.BeforeMedian), Strings.Get("LabelAfter"), V(r.AfterMedian), delta,
            Present.Outcome(r.Outcome), r.LimitedBaseline && r.Outcome != ComparisonOutcome.NotEnoughData ? Present.LimitedBaseline() : Present.Confidence(r.Confidence),
            Present.Evidence(r.Kind == MeasurementKind.Measured ? row.MetricKey == MetricKeys.StartupItems ? EvidenceBasis.ObservedCount : EvidenceBasis.Measured : EvidenceBasis.Estimated), note);
    }
}

/// <summary>One "slower since update or driver X" line. The chip is the cause label: Confirmed only for a measured attribution, everything else is Suspected.</summary>
public sealed record AttributionRowModel(string When, string Sentence, ChipSpec Cause)
{
    public override string ToString() => $"{When}. {Sentence}";
    public string AutomationName => $"{When}. {Sentence}. {Cause.Text}";
}

/// <summary>The lines (or the plain reason there are none): <see cref="Message"/> is "no data yet" or "nothing linked", null when there are lines.</summary>
public sealed record AttributionView(IReadOnlyList<AttributionRowModel> Rows, string? Message);

public static class AttributionPresenter
{
    public static AttributionView Build(AttributionModel m)
    {
        var rows = m.Lines.Select(Row).ToList();
        return new AttributionView(rows, rows.Count > 0 ? null : Strings.Get(m.NoData ? "AttrNoData" : "AttrNone"));
    }

    private static AttributionRowModel Row(AttributionLine l)
    {
        var metric = l.MetricKey switch
        {
            MetricKeys.BootSeconds => Strings.Get("TileBoot"),
            MetricKeys.LatencyMs => Strings.Get("TileLatency"),
            MetricKeys.StartupItems => Strings.Get("TileStartup"),
            MetricKeys.FreePercent => Strings.Get("TileFreeSpacePercent"),
            _ => Strings.Get("AttrMetricOther"),
        };
        return new AttributionRowModel(l.AtUtc.ToLocalTime().ToString("d", CultureInfo.CurrentCulture), Fmt.S("AttrLine_" + l.Cause, metric, Fmt.Name(l.Title)),
            Present.Cause(l.Evidence == EvidenceBasis.Measured ? CauseLabel.Confirmed : CauseLabel.Suspected));
    }
}

/// <summary>Live-diagnosis statements in words. The sentence is picked by id (and argument count); the numbers and program names come from the statement.</summary>
public static class LivePresenter
{
    public static string Sentence(LiveStatement s)
    {
        var key = "LD_" + Fmt.Key(s.Id) + (s.Args is { Count: > 0 } a ? "_" + a.Count : "");
        // Program names are shown as measured (local display only); numbers were formatted invariant, so they are shown as given.
        return Fmt.Has(key) ? string.Format(CultureInfo.CurrentCulture, Strings.Get(key), (s.Args ?? []).Cast<object>().ToArray()) : s.Text;
    }

    public static ChipSpec LabelChip(EvidenceLabel l) => Present.Cause(l switch { EvidenceLabel.Confirmed => CauseLabel.Confirmed, EvidenceLabel.Suspected => CauseLabel.Suspected, _ => CauseLabel.Unknown });

    public static string NotMeasured(string key) => Strings.Get("LiveGap_" + Fmt.Key(key));
}
