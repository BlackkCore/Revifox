using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

public sealed record SafeExclusion(string EntryId, string Reason, bool DiagnosisOnly);

public sealed record SafePlanSelection(
    IReadOnlyList<CatalogEntry> RecommendedSafeEntries,
    IReadOnlyList<SafeExclusion> Excluded,
    bool ManagedPcBanner,
    ManagedPcState ManagedPcState,
    bool HealthyPcRuleApplied,
    string Summary);

/// <summary>
/// M6-5 Safe-tier "Fix safe issues" planner enforcing the Healthy-PC rule (spec §23), managed-PC/policy gating (§7),
/// OEM &amp; Microsoft publisher rules, compatibility, and dependency checks. Pure logic inside <c>Revifox.Engine</c>
/// (zero Windows APIs) reusing <see cref="CatalogLinter"/> and <see cref="EngineAuthorization"/>.
/// </summary>
public static class SafeFixPlanner
{
    public static SafePlanSelection SelectSafeFixes(
        IReadOnlyList<Finding> findings,
        IReadOnlyList<CatalogEntry> catalogEntries,
        string featureVersion,
        PcProfile pc,
        ITargetEnumerator targets,
        IDependencyProbe? dependencies = null)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var actionableMetrics = findings
            .Where(f => f.Actionability == FindingActionability.Actionable && !f.Suppressed && !f.PolicyControlled && !string.IsNullOrEmpty(f.MetricItCanMove))
            .Select(f => f.MetricItCanMove!)
            .ToHashSet(StringComparer.Ordinal);
        return SelectSafeFixesByMetrics(actionableMetrics, catalogEntries, featureVersion, pc, targets, dependencies);
    }

    public static SafePlanSelection SelectSafeFixesByMetrics(
        IReadOnlySet<string> actionableMetrics,
        IReadOnlyList<CatalogEntry> catalogEntries,
        string featureVersion,
        PcProfile pc,
        ITargetEnumerator targets,
        IDependencyProbe? dependencies = null)
    {
        ArgumentNullException.ThrowIfNull(actionableMetrics);
        ArgumentNullException.ThrowIfNull(catalogEntries);
        ArgumentNullException.ThrowIfNull(pc);
        ArgumentNullException.ThrowIfNull(targets);

        var recommended = new List<CatalogEntry>();
        var excluded = new List<SafeExclusion>();

        // Healthy-PC rule (spec §23): if no measured metric has an actionable finding, offer ZERO Safe recommendations.
        if (actionableMetrics.Count == 0)
        {
            foreach (var raw in catalogEntries)
            {
                if (raw is not null && raw.Tier == Tier.Safe)
                    excluded.Add(new(raw.Id, "healthy-PC rule: no measured metric needs a Safe fix", DiagnosisOnly: true));
            }
            return new(
                recommended,
                excluded,
                pc.ManagedBanner,
                pc.ManagedState,
                HealthyPcRuleApplied: true,
                Summary: pc.ManagedBanner
                    ? "No safe changes recommended: this PC is managed or has no actionable measured metrics."
                    : "No safe changes recommended: measured metrics are healthy (healthy-PC rule).");
        }

        foreach (var raw in catalogEntries)
        {
            if (raw is null) continue;
            var entry = EngineAuthorization.SnapshotEntry(raw);

            if (entry.Tier != Tier.Safe)
            {
                excluded.Add(new(entry.Id, "NeedsOk tier requires explicit user approval and is excluded from 'Fix safe issues'", DiagnosisOnly: false));
                continue;
            }
            if (entry.OemRole is OemRole.UnknownOem or OemRole.HardwareFunction)
            {
                excluded.Add(new(entry.Id, "unknown OEM or hardware-function software is never Safe tier", DiagnosisOnly: true));
                continue;
            }

            // Re-lint (ENGINE-MUST 1)
            var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog
            {
                SchemaVersion = CatalogSchema.CurrentVersion,
                MinEngineVersion = "1.0.0",
                Version = 1,
                Entries = [entry],
            });
            if (CatalogLinter.HasErrors(lint))
            {
                excluded.Add(new(entry.Id, "failed catalog lint", DiagnosisOnly: true));
                continue;
            }

            if (!MovesAnActionableMetric(entry, actionableMetrics))
            {
                excluded.Add(new(entry.Id, "healthy-PC rule: entry does not move any currently actionable measured metric", DiagnosisOnly: true));
                continue;
            }

            var decision = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
                Entry: entry,
                SpecificOp: null,
                LiveTarget: null,
                FeatureVersion: featureVersion,
                Pc: pc,
                Targets: targets,
                Dependencies: dependencies,
                RequireLiveGate: false,
                ExplicitOptIn: false,
                ApprovedEntryIds: null,
                PersistedMinimum: DependencyPolicy.Unestablished,
                EnforceMinimumValidationInDryRun: false,
                RequireApprovalEvenInDryRun: true));

            if (!decision.Authorized)
            {
                excluded.Add(new(entry.Id, decision.Reason, decision.DiagnosisOnly));
                continue;
            }

            recommended.Add(entry);
        }

        var summary = recommended.Count == 0
            ? "No safe changes are eligible on this PC."
            : $"{recommended.Count} safe change(s) ready to preview in dry-run.";
        return new(recommended, excluded, pc.ManagedBanner, pc.ManagedState, HealthyPcRuleApplied: false, summary);
    }

    private static bool MovesAnActionableMetric(CatalogEntry entry, IReadOnlySet<string> actionableMetrics)
    {
        foreach (var op in entry.Apply)
        {
            var moves = OperationInfo.KindOf(op) switch
            {
                OperationKind.DisableStartupEntry or OperationKind.SetServiceStartType or OperationKind.DisableScheduledTask =>
                    actionableMetrics.Contains(nameof(HealthScoreKind.Boot)) || actionableMetrics.Contains(nameof(HealthScoreKind.MemoryPressure)),
                OperationKind.CleanRegenerableLocation =>
                    actionableMetrics.Contains(nameof(HealthScoreKind.Storage)),
                _ => false,
            };
            if (moves) return true;
        }
        return false;
    }
}
