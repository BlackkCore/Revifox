using System.Globalization;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;

namespace Revifox.App.Design.Gallery;

public enum FixtureKind { Healthy, OneFinding }

public sealed record ChecklistView(string Heading, string Intro, IReadOnlyList<ApprovalItem> Items);

public sealed record TimelineView(string Title, string Summary, IReadOnlyList<BootPoint> Points, double Median, bool Preliminary, IReadOnlyList<TimelineRowView> Rows, string Footnote);

public sealed record GalleryState(
    FixtureKind Kind, string Label, double? Score, double Uncertainty, string ScoreText, string ScoreSub, string ScoreSummary, string Basis,
    IReadOnlyList<ContributionRow> Contributions, IReadOnlyList<TileView> Tiles, BannerKind BannerKind, string BannerPrefix, string BannerText,
    IReadOnlyList<FindingView> Findings, ComparisonView Comparison, TimelineView Timeline, ChecklistView? Checklist, IReadOnlyList<GapView> Gaps)
{
    public bool HasFindings => Findings.Count > 0;
    public bool HasChecklist => Checklist is not null;
    public bool HasGaps => Gaps.Count > 0;
}

/// <summary>
/// Fixture data for the gallery: two labelled PC states built from the real Core enums and the real Present mapping. Every number and name is made up
/// (fake app names only) and the gallery says so on screen; nothing here is read from a PC.
/// </summary>
public static class GalleryFixtures
{
    private static string S(string key, CultureInfo c, params object[] args) => string.Format(c, Strings.Get(key), args);

    public static GalleryState Create(FixtureKind kind, CultureInfo? culture = null)
    {
        culture ??= CultureInfo.CurrentUICulture;
        return kind == FixtureKind.Healthy ? Healthy(culture) : OneFinding(culture);
    }

    private static string N(double v, CultureInfo c) => v.ToString("0", c);

    private static ContributionRow Row(HealthScoreKind kind, double? value, EvidenceBasis basis, CultureInfo c, string? gap = null) => new(
        Strings.Get("Score" + kind),
        S("WeightFormat", c, HealthScoreModel.WeightOf(kind)),
        value, value is { } v ? N(v, c) : Strings.Get("ValueNotMeasured"),
        value is null ? Present.NotMeasured() : Present.Evidence(basis), gap);

    private static readonly DateTime D0 = new(2026, 11, 1, 8, 0, 0, DateTimeKind.Local);

    private static IReadOnlyList<BootPoint> Boots(int[] seconds, int daysBack) =>
        seconds.Select((s, i) => new BootPoint(D0.AddDays(i * (double)daysBack / seconds.Length), s)).ToList();

    private static GalleryState Healthy(CultureInfo c)
    {
        var points = Boots([27, 26, 29, 27, 31, 25, 28, 27, 28, 25, 27, 30, 26, 27], 14);
        var rows = new[]
        {
            new TimelineRowView(D0.AddDays(11).ToString("d", c), Strings.Get("KindWindowsUpdateInstalled"), "Cumulative Update for Windows 11 (KB5000001)", null, null),
            new TimelineRowView(D0.AddDays(3).ToString("d", c), Strings.Get("KindSoftwareInstalled"), "Example Photo Editor 4.2", null, null),
        };
        return new GalleryState(FixtureKind.Healthy, Strings.Get("FixtureHealthy"), 94, 3, N(94, c), Strings.Get("ScoreOutOf"),
            S("ScoreSummaryFormat", c, 94, 3, 6, 6), S("BasisFormat", c, 6, 6),
            [
                Row(HealthScoreKind.Responsiveness, 96, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Boot, 92, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.MemoryPressure, 98, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Storage, 90, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Stability, 100, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.BackgroundLoad, 88, EvidenceBasis.Estimated, c),
            ],
            [
                new(Strings.Get("TileBoot"), N(27, c), Strings.Get("UnitSeconds"), S("SpreadFormat", c, N(2, c), Strings.Get("UnitSeconds")), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileFreeSpace"), N(212, c), Strings.Get("UnitGb"), S("PercentFormat", c, N(46, c)), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileLatency"), N(4, c), Strings.Get("UnitMs"), S("SpreadFormat", c, N(1, c), Strings.Get("UnitMs")), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileStartup"), N(9, c), Strings.Get("UnitItems"), null, Present.Evidence(EvidenceBasis.ObservedCount)),
            ],
            BannerKind.Positive, Strings.Get("BannerPrefixAllGood"), Strings.Get("BannerHealthy"),
            [],
            new ComparisonView(Strings.Get("TileBoot"), Strings.Get("LabelEarlier"), S("SecondsFormat2", c, N(27, c)), Strings.Get("LabelRecent"), S("SecondsFormat2", c, N(26, c)),
                Strings.Get("DeltaNone"), Present.Outcome(ComparisonOutcome.NoMeasurableChange), Present.Confidence(ComparisonConfidence.Confirmed), Present.Evidence(EvidenceBasis.Measured),
                S("NoteWithinSpread", c, N(2, c), N(1, c))),
            new TimelineView(Strings.Get("TimelineTitle"), S("TimelineSummaryFormat", c, 14, N(27, c)), points, 27, false, rows, Strings.Get("TimelineFootnote")),
            null, []);
    }

    private static GalleryState OneFinding(CultureInfo c)
    {
        var points = Boots([27, 26, 29, 27, 31, 25, 28, 27, 28, 25, 27, 30, 41, 40, 43, 39, 42, 41, 44, 40], 20);
        var rows = new[]
        {
            new TimelineRowView(D0.AddDays(12).ToString("d", c), Strings.Get("StepSlowerTitle"), S("StepSlowerDetail", c, N(14, c)),
                Present.Cause(CauseLabel.Suspected), S("CauseDetailFormat", c, "Example Photo Editor 4.2")),
            new TimelineRowView(D0.AddDays(11).ToString("d", c), Strings.Get("KindSoftwareInstalled"), "Example Photo Editor 4.2", null, null),
            new TimelineRowView(D0.AddDays(3).ToString("d", c), Strings.Get("KindDriverInstalled"), "Example Audio Driver 1.0.7", null, null),
        };
        var finding = new FindingView(
            Present.Severity(FindingSeverity.Warning), S("FindingBootTitle", c, N(14, c)), S("FindingBootBody", c, N(41, c), N(27, c)),
            Present.Evidence(EvidenceBasis.Measured), Present.Actionability(FindingActionability.Actionable, ActionTier.NeedsOk),
            Present.Cause(CauseLabel.Suspected), S("CauseDetailFormat", c, "Example Photo Editor 4.2"),
            [
                S("FactRecent", c, N(41, c), 5, N(3, c)), S("FactEarlier", c, N(27, c), 14, N(2, c)),
                S("FactStartupItems", c, 23, 14), Strings.Get("FactConfidenceConfirmed"),
            ]);
        var checklist = new ChecklistView(Strings.Get("ChecklistHeading"), Strings.Get("ChecklistIntro"),
            [
                new ApprovalItem(S("ItemStartupTitle", c, "Example Sync Helper"), Strings.Get("ItemStartupBody"), ReversibilityClass.Reversible),
                new ApprovalItem(S("ItemRemoveTitle", c, "Example Old Tool 2.0"), Strings.Get("ItemRemoveBody"), ReversibilityClass.PartlyReversible),
            ]);
        return new GalleryState(FixtureKind.OneFinding, Strings.Get("FixtureFinding"), 78, 5, N(78, c), Strings.Get("ScoreOutOf"),
            S("ScoreSummaryFormat", c, 78, 5, 5, 6), S("BasisFormat", c, 5, 6),
            [
                Row(HealthScoreKind.Responsiveness, 82, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Boot, 61, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.MemoryPressure, 88, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Storage, 90, EvidenceBasis.Measured, c),
                Row(HealthScoreKind.Stability, null, EvidenceBasis.Measured, c, S("GapStabilityDays", c, 6, 30)),
                Row(HealthScoreKind.BackgroundLoad, 70, EvidenceBasis.Estimated, c),
            ],
            [
                new(Strings.Get("TileBoot"), N(41, c), Strings.Get("UnitSeconds"), S("SpreadFormat", c, N(3, c), Strings.Get("UnitSeconds")), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileFreeSpace"), N(38, c), Strings.Get("UnitGb"), S("PercentFormat", c, N(8, c)), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileLatency"), N(5, c), Strings.Get("UnitMs"), S("SpreadFormat", c, N(1, c), Strings.Get("UnitMs")), Present.Evidence(EvidenceBasis.Measured)),
                new(Strings.Get("TileStartup"), N(23, c), Strings.Get("UnitItems"), null, Present.Evidence(EvidenceBasis.ObservedCount)),
            ],
            BannerKind.Caution, Strings.Get("BannerPrefixHeadsUp"), Strings.Get("BannerBootLogOld"),
            [finding],
            new ComparisonView(Strings.Get("TileBoot"), Strings.Get("LabelEarlier"), S("SecondsFormat2", c, N(27, c)), Strings.Get("LabelRecent"), S("SecondsFormat2", c, N(41, c)),
                S("DeltaSlower", c, N(14, c)), Present.Outcome(ComparisonOutcome.Regressed), Present.Confidence(ComparisonConfidence.Confirmed), Present.Evidence(EvidenceBasis.Measured), null),
            new TimelineView(Strings.Get("TimelineTitle"), S("TimelineSummaryFormat", c, 20, N(34, c)), points, 34, false, rows, Strings.Get("TimelineFootnote")),
            checklist,
            [new GapView(Strings.Get("ScoreStability"), S("GapStabilityDays", c, 6, 30))]);
    }
}
