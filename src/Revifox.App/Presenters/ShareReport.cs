using System.Globalization;
using System.Text;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.Core;

namespace Revifox.App.Presenters;

/// <summary>What the user ticked for the report. Everything here is on the allow-list (numbers and counts, no score) and program names are opt-in ONE BY ONE: only a name listed in <see cref="SelectedNames"/> is ever written.</summary>
public sealed record ReportOptions(bool IncludeMetrics = true, bool IncludeComparisons = true, IReadOnlyCollection<string>? SelectedNames = null);

/// <summary>
/// The ONLY data a report can be built from: metric numbers, comparison results, a scan date and an optional list of program
/// names the user may choose to include. There is no field for a PC name, user name, serial, path or any free text, so none can leak by accident.
/// </summary>
public sealed record ReportInput(DateTimeOffset? ScanDateUtc, IReadOnlyList<MetricFact> Metrics, IReadOnlyList<ComparisonRow> Comparisons, IReadOnlyList<string> SuspectNames, bool Illustrative = false);

/// <summary>Builds the shareable text. Measured, estimated and counted values keep their own label in the text, exactly as on screen.</summary>
public static class ShareReport
{
    public static string Build(ReportInput input, ReportOptions options)
    {
        var sb = new StringBuilder();
        var names = input.SuspectNames.Where(n => options.SelectedNames?.Contains(n) == true).ToList();
        // Spec 24: illustrative numbers are labelled, first thing, so a report of fixture data can never be passed off as a measurement.
        if (input.Illustrative) { sb.AppendLine(Strings.Get("ReportIllustrative")); sb.AppendLine(); }
        sb.AppendLine(Strings.Get("ReportTitle"));
        if (input.ScanDateUtc is { } day) sb.AppendLine(Fmt.S("ReportDateFormat", day.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)));
        sb.AppendLine(Strings.Get("ReportLabelsNote"));

        if (options.IncludeMetrics && input.Metrics.Count > 0)
        {
            sb.AppendLine();
            foreach (var t in ScorePresenter.Tiles(input.Metrics).Zip(input.Metrics))
                sb.AppendLine($"- {t.First.Label}: {t.First.Value} {t.First.Unit}{(t.First.Spread is { } sp ? " (" + sp + ")" : "")} {Tag(t.Second.Basis)}");
        }

        if (options.IncludeComparisons && input.Comparisons.Count > 0)
        {
            sb.AppendLine();
            foreach (var c in input.Comparisons.Select(r => ComparisonPresenter.View(r, advanced: false)))
                sb.AppendLine($"- {c.Metric}: {c.BeforeValue} → {c.AfterValue}; {c.Delta}; {c.Outcome.Text}, {c.Confidence.Text} ({c.Evidence.Text})");
        }

        if (names.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(Strings.Get("ReportSuspectsHeading"));
            foreach (var name in names) sb.AppendLine("- " + name);
        }

        sb.AppendLine();
        sb.AppendLine(Strings.Get(names.Count > 0 ? "ReportFooterWithNames" : "ReportFooterNoNames"));
        return sb.ToString().TrimEnd();
    }

    private static string Tag(EvidenceBasis b) => "[" + Present.Evidence(b).Text + "]";
}
