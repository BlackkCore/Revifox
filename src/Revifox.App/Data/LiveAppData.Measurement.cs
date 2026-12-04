using System.IO;
using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.App.Data;

// Measured results, startup cost and update/driver attribution. The honesty rules live in Core (ChangeMeasurement, StartupCosts, UpdateDriverAttribution); this only reads and maps.
public sealed partial class LiveAppData
{
    private IAppliedChangeSource? _appliedChanges;
    internal IAppliedChangeSource AppliedChanges
    {
        get => _appliedChanges ??= new EngineJournalAppliedChangeSource(AppPaths.AppliedChangesPathFor(_sharedPath));
        init => _appliedChanges = value;
    }

    /// <summary>Real committed applies only: dry-run rows never create or appear in a result. Pending ones still collect comparable boots.</summary>
    public ResultsModel LoadResults()
    {
        var real = AppliedChanges.Read().Where(c => c.IsRealCommit).ToList();
        if (real.Count == 0) return new([], NothingAppliedYet: true);

        IReadOnlyList<BootRecord> boots = [];
        IReadOnlyList<TimelineEvent> events = [];
        try
        {
            using var shared = OpenReadOrNull(_sharedPath);
            if (shared is not null) { boots = shared.GetBoots(); events = shared.GetTimelineEvents(); }
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException) { /* no boots: every change reads as pending */ }

        var measured = ChangeMeasurement.Measure(real, boots,
            events.Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc));
        var timestampCounts = real
            .GroupBy(c => c.AppliedAtUtc)
            .ToDictionary(g => g.Key, g => g.Count());
        return new ResultsModel(
            [.. measured.Where(m => !m.IsPending).Select(m => new ComparisonRow(
                MetricKeys.BootSeconds,
                m.Result!,
                EntryId: m.Change.EntryId,
                FixTitle: m.Change.Title,
                AppliedAtUtc: m.Change.AppliedAtUtc,
                IsReverted: m.Change.IsReverted,
                SharedBatchWindow: timestampCounts.GetValueOrDefault(m.Change.AppliedAtUtc, 1) > 1))],
            NothingAppliedYet: false,
            [.. measured.Where(m => m.IsPending).Select(m => new PendingResult(m.Change.EntryId, m.Change.Title, m.Change.AppliedAtUtc, m.BootsSeen, m.BootsNeeded))]);
    }

    /// <summary>
    /// The current startup items (a few registry values and two folder listings, no scan) with the cost Windows recorded for each, null = not measured.
    /// The degradation log is admin-only and only fires above a threshold, so most rows are null. <c>CatalogEntryId</c> stays null until the catalog maps entries.
    /// </summary>
    public StartupModel LoadStartup()
    {
        var read = ReadStartupItems();
        var rows = StartupCosts.For(read.Items, new DegradationEventReader(new WindowsEventSource()).Read());
        var catalog = Revifox.CatalogView.ShippedCatalog.Current;
        return new StartupModel(
            [.. rows.Select(r => new StartupRow(r.Item.Id, r.Item.Name, r.Item.Publisher, r.Item.Source, r.Item.Enabled, r.CostSeconds,
                StartupTargetToken.ScopeOf(r.Item.Source) is { } scope ? catalog.ForRunValue(scope, r.Item.Name)?.Id : null, r.Eligibility))],
            NoScanYet: read.Status != SourceStatus.Ok,
            TemplateEntryId: catalog.Entries.FirstOrDefault(e => e.IsTemplate)?.Id);
    }

    /// <summary>"Slower since update/driver X" from the stored boots and events. NoData only when there are no stored boots to judge a slowdown on.</summary>
    public AttributionModel LoadAttribution()
    {
        try
        {
            using var shared = OpenReadOrNull(_sharedPath);
            var boots = shared?.GetBoots() ?? [];
            if (shared is null || boots.Count == 0) return new([], NoData: true);
            var degradations = new DegradationEventReader(new WindowsEventSource()).Read();
            var facts = UpdateDriverAttribution.Build(boots, shared.GetTimelineEvents(), degradations.Status == SourceStatus.Ok ? degradations.Data : []);
            return new AttributionModel([.. facts.Select(Line)], NoData: false);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new([], NoData: true);
        }
    }

    private static AttributionLine Line(AttributionFact f) => new(f.AtUtc,
        f.Kind switch { TimelineEventKind.WindowsUpdateInstalled => AttributionCause.WindowsUpdate, TimelineEventKind.DriverInstalled => AttributionCause.Driver, _ => AttributionCause.Other },
        f.Title, MetricKeys.BootSeconds,
        // EvidenceBasis has no Confirmed/Suspected; Windows' own measured cost is Measured, a mere recorded event nearby is never above Estimated.
        f.Label == CauseLabel.Confirmed ? EvidenceBasis.Measured : EvidenceBasis.Estimated);
}
