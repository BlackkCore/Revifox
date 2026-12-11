using System.Globalization;
using System.Text.RegularExpressions;
using Revifox.Core.Optimization;

namespace Revifox.Catalog;

public enum LintSeverity { Warning, Error }

/// <summary>One lint result. <see cref="EntryId"/> is null for catalog-level findings and "profile:&lt;id&gt;" for a profile finding (an id can never contain a colon, so it cannot name an entry).</summary>
public sealed record LintFinding(LintSeverity Severity, string Code, string? EntryId, string Message);

/// <summary>
/// Authoring/CI gate for a catalog. The model itself has no free-form
/// path/command/script/DLL/URL field, so those cannot be expressed; the linter additionally scans every string it does carry
/// (title, explanation, ids, targets) for those shapes, and enforces the deny-list, tier, reversibility, dependency, allow-list,
/// range and validation-status rules. Findings are sorted ordinally by (entry id, code, message, severity), catalog-level first, so output
/// is identical for any entry order. Errors must fail CI; warnings are advisory.
/// </summary>
public static partial class CatalogLinter
{
    public const int MaxTitleLength = 80;
    public const int MaxExplanationLength = 600;
    public const int MaxEntryIdLength = 64;

    private const int MaxProfiles = 16;
    private const int MaxEntriesPerBundle = 64;

    /// <summary>
    /// Lints <paramref name="catalog"/>. When the previously released catalog is given, also checks version increase and status regressions.
    /// <paramref name="engineBoundStartupTargets"/> is for the engine only: the bound-id targets (<see cref="TemplateTargets.IsBoundTargetId"/>) it produced
    /// itself for this plan; any other bound-id target is rejected.
    /// </summary>
    public static IReadOnlyList<LintFinding> Lint(Catalog catalog, Catalog? previous = null, IReadOnlySet<string>? engineBoundStartupTargets = null)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var findings = new List<LintFinding>();
        void Add(LintSeverity s, string code, string? id, string msg) => findings.Add(new LintFinding(s, code, id, msg));

        if (catalog.SchemaVersion != CatalogSchema.CurrentVersion)
            Add(LintSeverity.Error, "CAT-SCHEMA-VERSION", null, $"schemaVersion must be {CatalogSchema.CurrentVersion}, found {catalog.SchemaVersion}.");
        if (!EngineVersionShape().IsMatch(catalog.MinEngineVersion ?? ""))
            Add(LintSeverity.Error, "CAT-MIN-ENGINE-VERSION", null, "minEngineVersion must look like 'major.minor.patch' (digits only, up to 4 each).");
        if (catalog.Version <= 0)
            Add(LintSeverity.Error, "CAT-VERSION", null, $"version must be greater than 0, found {catalog.Version}.");
        else if (previous is not null && catalog.Version <= previous.Version)
            Add(LintSeverity.Error, "CAT-VERSION-NOT-MONOTONIC", null, $"version {catalog.Version} must be greater than the previous version {previous.Version}.");

        var entries = catalog.Entries ?? [];
        if (entries.Count == 0) Add(LintSeverity.Warning, "CAT-EMPTY", null, "Catalog has no entries.");

        foreach (var group in entries.GroupBy(e => e?.Id ?? "", StringComparer.Ordinal).Where(g => g.Count() > 1))
            Add(LintSeverity.Error, "CAT-ID-DUPLICATE", group.Key, $"Entry id '{Show(group.Key)}' is used {group.Count()} times.");

        var previousById = (previous?.Entries ?? []).Where(e => e is not null).GroupBy(e => e.Id, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            if (entry is null) { Add(LintSeverity.Error, "CAT-ENTRY-NULL", null, "Catalog contains a null entry."); continue; }
            LintEntry(entry, engineBoundStartupTargets, (s, c, m) => Add(s, c, entry.Id ?? "", m));
            if (previousById.TryGetValue(entry.Id ?? "", out var old)) LintRegression(entry, old, (s, c, m) => Add(s, c, entry.Id ?? "", m));
        }

        LintProfiles(catalog.Profiles, entries, (s, id, c, m) => Add(s, c, id, m));

        return findings
            .OrderBy(f => f.EntryId is null ? 0 : 1)
            .ThenBy(f => f.EntryId, StringComparer.Ordinal)
            .ThenBy(f => f.Code, StringComparer.Ordinal)
            .ThenBy(f => f.Message, StringComparer.Ordinal)
            .ThenBy(f => f.Severity)
            .Distinct()
            .ToList();
    }

    /// <summary>Parses then lints a JSON document; a document that does not parse as a catalog yields one error finding (CAT-OP-UNKNOWN for an unknown operation type, otherwise CAT-JSON-INVALID).</summary>
    public static IReadOnlyList<LintFinding> LintJson(string json, Catalog? previous = null)
    {
        try { return Lint(CatalogJson.Deserialize(json), previous); }
        catch (CatalogFormatException ex) { return [new LintFinding(LintSeverity.Error, ex.Code, null, ex.Message)]; }
    }

    public static bool HasErrors(IEnumerable<LintFinding> findings) => findings.Any(f => f.Severity == LintSeverity.Error);

    // ---------------------------------------------------------------------------------------------------------------------------

    private delegate void Report(LintSeverity severity, string code, string message);

    private static void LintEntry(CatalogEntry e, IReadOnlySet<string>? bound, Report r)
    {
        void Err(string code, string msg) => r(LintSeverity.Error, code, msg);
        void Warn(string code, string msg) => r(LintSeverity.Warning, code, msg);

        // identity and text
        if (!SlugShape().IsMatch(e.Id ?? "") || (e.Id?.Length ?? 0) > MaxEntryIdLength)
            Err("CAT-ID-FORMAT", $"Entry id must be a lowercase slug of at most {MaxEntryIdLength} characters ([a-z0-9] groups joined by single hyphens).");
        LintText(e.Title, "title", MaxTitleLength, prose: true, r);
        LintText(e.Explanation, "explanation", MaxExplanationLength, prose: true, r);
        ScanShapes(e.Id, "id", prose: false, r);

        // enums that can be undefined when built in code or if a converter is ever loosened
        CheckEnum(e.Tier, "tier", r);
        CheckEnum(e.Reversibility, "reversibility", r);
        CheckEnum(e.OemRole, "oemRole", r);
        CheckEnum(e.TargetPublisher, "targetPublisher", r);
        foreach (var d in e.DependencyChecks ?? []) CheckEnum(d, "dependencyCheck", r);
        if (e.PrerequisiteEntryIds is { } prerequisites
            && (prerequisites.Count > MaxEntriesPerBundle
                || prerequisites.Distinct(StringComparer.Ordinal).Count() != prerequisites.Count
                || prerequisites.Any(id => id is null || id.Length > MaxEntryIdLength || id == e.Id || !SlugShape().IsMatch(id))))
            Err("CAT-PREREQUISITE-ID", "Prerequisites must be distinct entry IDs other than the entry itself.");

        // compatibility
        var compat = e.Compatibility;
        var versions = compat?.FeatureVersions ?? [];
        if (versions.Count == 0) Err("CAT-COMPAT-EMPTY", "compatibility.featureVersions must not be empty.");
        if ((compat?.Editions ?? []).Count == 0) Err("CAT-COMPAT-EMPTY", "compatibility.editions must not be empty.");
        if ((compat?.Architectures ?? []).Count == 0) Err("CAT-COMPAT-EMPTY", "compatibility.architectures must not be empty.");
        foreach (var v in versions)
            if (!FeatureVersionShape().IsMatch(v ?? "")) Err("CAT-COMPAT-VERSION-FORMAT", $"Feature version '{Show(v)}' must look like '11-24H2'.");
        if (versions.Where(v => v is not null).Distinct(StringComparer.Ordinal).Count() != versions.Count(v => v is not null)
            || (compat?.Editions ?? []).Distinct().Count() != (compat?.Editions ?? []).Count
            || (compat?.Architectures ?? []).Distinct().Count() != (compat?.Architectures ?? []).Count)
            Err("CAT-COMPAT-DUPLICATE", "compatibility.featureVersions, editions and architectures must not repeat an item.");
        foreach (var ed in compat?.Editions ?? []) CheckEnum(ed, "edition", r);
        foreach (var a in compat?.Architectures ?? []) CheckEnum(a, "architecture", r);

        // operations and steps. Every detect/apply/verify/undo operation must be FULLY equal (record equality, parameters included)
        // to a declared operation, so the surface shown to the user is the surface that runs.
        var declaredOps = (e.Operations ?? []).Where(o => o is not null).ToList();
        var declared = declaredOps.ToHashSet();
        var declaredTargets = declaredOps.Select(TargetKey).ToHashSet(StringComparer.Ordinal);
        if ((e.Operations ?? []).Count == 0) Err("CAT-OPS-EMPTY", "operations must declare at least one operation.");
        var template = e.TargetTemplate is not null;
        LintStep(e.Operations, "operations", declared: null, declaredTargets, template, bound, r);
        LintStep(e.Detect, "detect", declared, declaredTargets, template, bound, r);
        LintStep(e.Apply, "apply", declared, declaredTargets, template, bound, r);
        LintStep(e.Verify, "verify", declared, declaredTargets, template, bound, r);
        LintStep(e.Undo, "undo", declared, declaredTargets, template, bound, r);

        // detect and verify state what "applied" looks like, so each must equal an apply operation (same kind, target and parameters).
        var applies = (e.Apply ?? []).Where(o => o is not null).ToList();
        foreach (var (step, list) in new[] { ("detect", e.Detect), ("verify", e.Verify) })
            foreach (var op in (list ?? []).Where(o => o is not null))
                if (!applies.Contains(op))
                    Err("CAT-STEP-INCONSISTENT", $"{step} {op.Kind} on '{Show(TargetName(op))}' does not equal any apply operation (detect and verify describe the applied state).");
        // ... and, when present, must cover EVERY apply target (a half-applied entry must not read as applied or verified).
        foreach (var (step, list) in new[] { ("detect", e.Detect), ("verify", e.Verify) })
        {
            var covered = (list ?? []).Where(o => o is not null).Select(TargetKey).ToHashSet(StringComparer.Ordinal);
            if (covered.Count == 0) continue; // an empty detect/verify has its own finding
            foreach (var ap in applies.Where(ap => !covered.Contains(TargetKey(ap))))
                Err("CAT-STEP-INCOMPLETE", $"{step} does not cover apply {ap.Kind} on '{Show(TargetName(ap))}'; it must list every target apply changes.");
        }
        foreach (var g in applies.GroupBy(TargetKey, StringComparer.Ordinal).Where(g => g.Count() > 1))
            Err("CAT-APPLY-DUPLICATE-TARGET", $"apply changes {g.First().Kind} '{Show(TargetName(g.First()))}' more than once.");

        if ((e.Detect ?? []).Count == 0) Err("CAT-DETECT-MISSING", "Entry has no detect step; the engine cannot tell whether it is applied.");
        if ((e.Apply ?? []).Count == 0) Err("CAT-APPLY-MISSING", "Entry has no apply step.");
        if ((e.Verify ?? []).Count == 0) Warn("CAT-VERIFY-MISSING", "Entry has no verify step.");

        var hasUndo = (e.Undo ?? []).Count > 0;
        if (e.Reversibility == Reversibility.Reversible && !hasUndo) Err("CAT-UNDO-MISSING", "A Reversible entry must declare an undo step.");
        if (e.Reversibility == Reversibility.NotReversible && e.Undo is not null) Warn("CAT-UNDO-UNEXPECTED", "A NotReversible entry declares an undo step.");

        var all = AllOps(e).ToList();
        if (all.Any(o => o is RemoveAppPackage or CleanRegenerableLocation or RemoveProvisionedPackage or UninstallMsiProduct) && e.Reversibility != Reversibility.NotReversible)
            Err("CAT-REVERSIBILITY-MISMATCH", "Removing an app/provisioned/MSI package or cleaning a regenerable location cannot be undone by the engine; the entry must be NotReversible.");

        if (e.Tier == Tier.Safe && all.Any(o => o is SetWindowsOptionalFeature or SetPerAppGpuPreference))
            Err("CAT-TIER-CONSENT", "Windows optional features and per-app GPU preferences always need the user's OK; they are never Safe tier.");
        // A feature change can need a restart before it can be undone, so nothing else may share its entry's rollback.
        if (applies.Any(o => o is SetWindowsOptionalFeature) && applies.Count > 1)
            Err("CAT-FEATURE-SOLE-OPERATION", "A Windows optional feature change must be the only operation of its entry.");
        var smb1 = all.OfType<SetWindowsOptionalFeature>().Where(f => WindowsServicingPolicy.IsSmb1(f.Feature.Value)).ToList();
        if (smb1.Any(f => f.State == EnabledState.Enabled) || (smb1.Count > 0 && e.Reversibility == Reversibility.Reversible))
            Err("CAT-FEATURE-SMB1", "Revifox never enables SMB1; an entry that turns it off must be NotReversible with no step that turns it on.");

        // undo must be the inverse of apply: same kind and target, different parameters. Reversible: one undo per apply operation.
        // Partly reversible: undo may cover part of apply. Any entry (NotReversible too): never an undo operation for something apply did not change.
        var undos = (e.Undo ?? []).Where(o => o is not null).ToList();
        if (undos.Count > 0)
        {
            foreach (var u in undos)
            {
                var partner = applies.FirstOrDefault(ap => TargetKey(ap) == TargetKey(u));
                if (partner is null) Err("CAT-UNDO-NOT-INVERSE", $"undo {u.Kind} on '{Show(TargetName(u))}' has no matching apply operation; undo may only restore what apply changes.");
                else if (partner.Equals(u)) Err("CAT-UNDO-NOT-INVERSE", $"undo {u.Kind} on '{Show(TargetName(u))}' is identical to its apply operation; it must restore a different value.");
            }
            foreach (var g in undos.GroupBy(TargetKey, StringComparer.Ordinal).Where(g => g.Count() > 1))
                Err("CAT-UNDO-NOT-INVERSE", $"more than one undo operation for {g.First().Kind} '{Show(TargetName(g.First()))}'.");
            if (e.Reversibility == Reversibility.Reversible)
                foreach (var ap in applies.Where(ap => !undos.Any(u => TargetKey(u) == TargetKey(ap))))
                    Err("CAT-UNDO-NOT-INVERSE", $"apply {ap.Kind} on '{Show(TargetName(ap))}' has no undo operation; a Reversible entry must undo everything it changes.");
        }

        // tier rules (table). Safe FAILS CLOSED: the entry's own claims (publisher) are never enough, see TargetPolicy.
        if (e.Tier == Tier.Safe)
        {
            if (e.TargetPublisher != TargetPublisher.ThirdParty)
                Err("CAT-TIER-MICROSOFT", "Microsoft/Windows services and settings are never Safe tier; they need the user's OK.");
            if (all.Any(o => o is DisableStartupEntry or SetServiceStartType or DisableScheduledTask)
                && (TargetPolicy.LooksLikeUpdaterText(e.Id) || TargetPolicy.LooksLikeUpdaterText(e.Title)
                    || all.Select(NamedTarget).Any(t => TargetPolicy.LooksLikeUpdaterText(t.Id))))
                Err("CAT-TIER-UPDATER", "Third-party software updater entries may delay security updates and are never Safe tier; they must be NeedsOk with an explicit warning.");
            foreach (var (what, id, allowListed) in all.Select(NamedTarget).Where(t => t.Id is not null).Distinct())
            {
                if (TargetPolicy.LooksMicrosoftOrWindows(id))
                    Err("CAT-TIER-MICROSOFT", $"{what} '{Show(id)}' looks like a Microsoft/Windows component; it is never Safe tier whatever the entry declares.");
                if (!allowListed)
                    Err("CAT-TIER-NOT-ALLOWLISTED", $"{what} '{Show(id)}' is not on the engine's known-third-party allow-list, so it cannot be Safe tier (unknown means needs the user's OK).");
            }
            if (applies.OfType<SetServiceStartType>().Any(s => s.StartType is ServiceStartType.Automatic or ServiceStartType.AutomaticDelayed))
                Err("CAT-TIER-ENABLES", "Safe tier never turns a service on (Automatic start); that needs the user's OK.");
            foreach (var pw in applies.OfType<SetPowerSetting>().Where(pw => Enum.IsDefined(pw.Setting)))
                if (!EngineSettings.SafePowerRange(pw.Setting).Contains(pw.Value))
                    Err("CAT-VALUE-OUT-OF-SAFE-RANGE", $"{pw.Setting} {pw.Value} is outside the Safe-tier range {EngineSettings.SafePowerRange(pw.Setting).Min}..{EngineSettings.SafePowerRange(pw.Setting).Max}; it needs the user to approve.");
            if (e.Reversibility != Reversibility.Reversible && !(all.Count > 0 && all.All(o => o is CleanRegenerableLocation)))
                Err("CAT-TIER-REVERSIBILITY", "Safe tier requires a Reversible entry, unless every operation cleans a regenerable location.");
        }
        foreach (var s in applies.OfType<SetServiceStartType>())
            if (s.StartType == ServiceStartType.Disabled && TargetPolicy.LooksLikeUpdaterText(s.Service.Value))
                Err("CAT-UPDATER-DISABLED", $"Updater service '{Show(s.Service.Value)}' must not be set to Disabled; use Manual at most so manual security updates still work.");
        if (e.Tier == Tier.Safe && e.OemRole is OemRole.UnknownOem or OemRole.HardwareFunction)
            Err("CAT-TIER-OEM", "Unknown OEM software and OEM hardware-function software are never Safe tier.");
        if (e.Tier == Tier.Safe && all.Any(o => o is RemoveAppPackage or RemoveProvisionedPackage or UninstallMsiProduct))
            Err("CAT-TIER-APP-REMOVAL", "Uninstalling or deprovisioning an app is never Safe tier.");
        if (e.TargetPublisher == TargetPublisher.Microsoft && (e.DependencyChecks ?? []).Count == 0)
            Warn("CAT-MS-NO-DEPENDENCY", "Entries on Microsoft components should declare dependency checks.");
        foreach (var s in applies.OfType<SetServiceStartType>())
            if (TargetPolicy.RequiredDependencyForService(s.Service.Value) is { } needed && !(e.DependencyChecks ?? []).Contains(needed))
                Err("CAT-DEPENDENCY-MISSING", $"Changing service '{Show(s.Service.Value)}' requires the {needed} dependency check.");

        if (e.TargetTemplate is { } tpl) LintTemplate(e, tpl, all, r);

        // validation ladder
        var tested = (e.TestedOn ?? []).Where(t => t is not null).ToList();
        foreach (var t in tested)
            if (!FeatureVersionShape().IsMatch(t.FeatureVersion ?? "") || t.Build <= 0)
                Err("CAT-TESTEDON-FORMAT", $"testedOn needs a feature version like '11-24H2' and a positive build (found '{Show(t.FeatureVersion)}', {t.Build}).");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in (e.Validation ?? []).Where(v => v is not null))
        {
            CheckEnum(v.Status, "validation status", r);
            if (!FeatureVersionShape().IsMatch(v.FeatureVersion ?? "")) Err("CAT-COMPAT-VERSION-FORMAT", $"Validation feature version '{Show(v.FeatureVersion)}' must look like '11-24H2'.");
            else if (!versions.Contains(v.FeatureVersion)) Err("CAT-VAL-VERSION-NOT-COMPATIBLE", $"Validation lists {v.FeatureVersion}, which is not in compatibility.featureVersions.");
            if (!seen.Add(v.FeatureVersion ?? "")) Err("CAT-VAL-DUPLICATE", $"More than one validation record for {Show(v.FeatureVersion)}.");
            if (v.Status >= ValidationStatus.DevPcValidated && !tested.Any(t => t.FeatureVersion == v.FeatureVersion))
                Err("CAT-VAL-NO-TESTEDON", $"{v.Status} for {Show(v.FeatureVersion)} requires a testedOn build for that feature version.");
            foreach (var ed in v.Editions ?? []) CheckEnum(ed, "validation edition", r);
            if (v.Editions is { } eds && (eds.Count == 0 || eds.Distinct().Count() != eds.Count || eds.Any(x => !(compat?.Editions ?? []).Contains(x))))
                Err("CAT-VAL-EDITIONS", $"Validation editions for {Show(v.FeatureVersion)} must be non-empty, without repeats, and listed in compatibility.editions.");
            else if (v.Editions is null && v.Status >= ValidationStatus.DevPcValidated)
                Err("CAT-VAL-EDITIONS", $"{v.Status} for {Show(v.FeatureVersion)} must list the editions it was validated on.");
        }
    }

    /// <summary>
    /// Template entries (unknown third-party startup items, explained, needs the user's OK). The engine binds the one target at plan time;
    /// until then every code path fails closed. Tier, reversibility, publisher and OEM role are pinned so no planner can treat it as a Safe fix.
    /// </summary>
    private static void LintTemplate(CatalogEntry e, TargetTemplate tpl, List<Operation> all, Report r)
    {
        void Err(string code, string msg) => r(LintSeverity.Error, code, msg);
        CheckEnum(tpl, "targetTemplate", r);
        if (e.Tier != Tier.NeedsOk) Err("CAT-TEMPLATE-TIER", "A template entry is always NeedsOk; it is never part of 'Fix safe issues'.");
        if (e.Reversibility != Reversibility.Reversible) Err("CAT-TEMPLATE-REVERSIBILITY", "A template entry must be Reversible.");
        if (e.TargetPublisher != TargetPublisher.ThirdParty) Err("CAT-TEMPLATE-PUBLISHER", "A template entry targets third-party startup items only; Microsoft items need their own entry.");
        // strict reading of the OEM rule: the template's target is unknown software, so it is declared UnknownOem (never None or Bloat, which would read as a vetted item).
        if (e.OemRole != OemRole.UnknownOem) Err("CAT-TEMPLATE-OEM", "A template entry must declare oemRole UnknownOem: its target is not known until the engine binds it.");
        if (tpl == TargetTemplate.SelectedGame)
        {
            if (all.Any(o => o is not SetPerAppGpuPreference)) Err("CAT-TEMPLATE-OPS", "A selected-game template may only use SetPerAppGpuPreference.");
            var apps = all.OfType<SetPerAppGpuPreference>().Select(o => o.App.Value).Distinct(StringComparer.Ordinal).ToList();
            if (apps.Count != 1 || !TemplateTargets.IsSelectedGamePlaceholder(apps[0]))
                Err("CAT-TEMPLATE-TARGET", "A selected-game template has exactly one target: the reserved selected-game placeholder.");
            return;
        }
        if (all.Any(o => o is not DisableStartupEntry)) Err("CAT-TEMPLATE-OPS", "A template entry may only use DisableStartupEntry.");
        var targets = all.OfType<DisableStartupEntry>().Select(o => o.Entry.Value).Distinct(StringComparer.Ordinal).ToList();
        if (targets.Count != 1 || !TemplateTargets.IsPlaceholder(targets[0]))
            Err("CAT-TEMPLATE-TARGET", "A template entry has exactly one startup target: the reserved placeholder.");
    }

    private static void LintProfiles(IReadOnlyList<Profile>? profiles, IReadOnlyList<CatalogEntry> entries, Action<LintSeverity, string?, string, string> add)
    {
        if (profiles is null) return;
        if (profiles.Count > MaxProfiles) add(LintSeverity.Error, null, "CAT-PROFILE-COUNT", $"A catalog has at most {MaxProfiles} profiles, found {profiles.Count}.");
        var byId = entries.Where(e => e is not null).GroupBy(e => e.Id ?? "", StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        foreach (var group in profiles.Where(p => p is not null).GroupBy(p => p.Id ?? "", StringComparer.Ordinal).Where(g => g.Count() > 1))
            add(LintSeverity.Error, "profile:" + group.Key, "CAT-PROFILE-ID-DUPLICATE", $"Profile id '{Show(group.Key)}' is used {group.Count()} times.");

        foreach (var p in profiles)
        {
            if (p is null) { add(LintSeverity.Error, null, "CAT-PROFILE-NULL", "Catalog contains a null profile."); continue; }
            var who = "profile:" + p.Id;
            void Err(string code, string msg) => add(LintSeverity.Error, who, code, msg);
            if (!SlugShape().IsMatch(p.Id ?? "") || (p.Id?.Length ?? 0) > MaxEntryIdLength)
                Err("CAT-PROFILE-ID-FORMAT", $"Profile id must be a lowercase slug of at most {MaxEntryIdLength} characters.");
            LintText(p.Title, "profile title", MaxTitleLength, prose: true, (s, c, m) => add(s, who, c, m));
            LintText(p.Explanation, "profile explanation", MaxExplanationLength, prose: true, (s, c, m) => add(s, who, c, m));
            CheckEnum(p.Tier, "profile tier", (s, c, m) => add(s, who, c, m));

            var ids = p.EntryIds ?? [];
            if (ids.Count == 0) Err("CAT-PROFILE-EMPTY", "A profile must list at least one entry.");
            if (ids.Count > MaxEntriesPerBundle) Err("CAT-PROFILE-COUNT", $"A profile lists at most {MaxEntriesPerBundle} entries, found {ids.Count}.");
            foreach (var g in ids.GroupBy(i => i ?? "", StringComparer.Ordinal).Where(g => g.Count() > 1))
                Err("CAT-PROFILE-ENTRY-DUPLICATE", $"Profile lists entry '{Show(g.Key)}' more than once.");
            foreach (var id in ids.Select(i => i ?? "").Distinct(StringComparer.Ordinal))
            {
                if (!byId.TryGetValue(id, out var entry)) { Err("CAT-PROFILE-ENTRY-MISSING", $"Profile lists '{Show(id)}', which is not an entry of this catalog."); continue; }
                if (entry.TargetTemplate is not null) Err("CAT-PROFILE-TEMPLATE", $"Profile lists template entry '{Show(id)}'; a template is never part of a bundle.");
                if (p.Tier == Tier.Safe && entry.Tier != Tier.Safe) Err("CAT-PROFILE-TIER", $"A Safe profile lists '{Show(id)}', which needs the user's OK.");
            }
        }
    }

    private static void LintRegression(CatalogEntry now, CatalogEntry old, Report r)
    {
        foreach (var v in (now.Validation ?? []).Where(v => v is not null))
        {
            var before = (old.Validation ?? []).Where(o => o is not null).FirstOrDefault(o => o.FeatureVersion == v.FeatureVersion);
            if (before is not null && v.Status < before.Status)
                r(LintSeverity.Error, "CAT-VAL-REGRESSION", $"Validation for {Show(v.FeatureVersion)} regressed from {before.Status} to {v.Status}.");
        }
    }

    private static void LintStep(IReadOnlyList<Operation>? ops, string step, HashSet<Operation>? declared, HashSet<string> declaredTargets, bool template, IReadOnlySet<string>? bound, Report r)
    {
        foreach (var op in ops ?? [])
        {
            if (op is null) { r(LintSeverity.Error, "CAT-OP-NULL", $"{step} contains a null operation."); continue; }
            if (declared is not null && !declared.Contains(op))
            {
                // same kind and target but other parameters: the declared (shown) surface differs from what would run
                var code = declaredTargets.Contains(TargetKey(op)) ? "CAT-STEP-PARAM-MISMATCH" : "CAT-STEP-UNDECLARED";
                r(LintSeverity.Error, code, $"{step} uses {op.Kind} on '{Show(TargetName(op))}' with parameters that are not listed in operations.");
            }
            LintOperation(op, step, template, bound, r);
        }
    }

    private static void LintOperation(Operation op, string step, bool template, IReadOnlySet<string>? bound, Report r)
    {
        void Err(string code, string msg) => r(LintSeverity.Error, code, $"{step}: {msg}");

        void Target(EngineTargetId id, string what)
        {
            if (!id.IsValid) Err("CAT-TARGET-ID-FORMAT", $"{what} '{Show(id.Value)}' is not a valid engine target id (letters, digits, '.', '_', '-'; no paths, URLs or commands).");
            // the placeholder exists only as the startup target of a template entry; a Run token or an engine-bound id never appears in a catalog entry,
            // except a bound id the engine itself made for this plan (see TemplateTargets)
            var reserved = TemplateTargets.IsPlaceholderLike(id.Value) || TemplateTargets.IsBoundRunToken(id.Value) || TemplateTargets.IsBoundTargetId(id.Value)
                || TemplateTargets.IsBoundGpuTarget(id.Value);
            var allowed = op is DisableStartupEntry
                    && ((template && TemplateTargets.IsPlaceholder(id.Value)) || (TemplateTargets.IsBoundTargetId(id.Value) && bound?.Contains(id.Value) == true))
                || op is SetPerAppGpuPreference && ((template && TemplateTargets.IsSelectedGamePlaceholder(id.Value))
                    || (TemplateTargets.IsBoundGpuTarget(id.Value) && bound?.Contains(id.Value) == true));
            if (reserved && !allowed)
                Err("CAT-TARGET-PLACEHOLDER-MISPLACED", $"{what} '{Show(id.Value)}' is a reserved template target; it is valid only as the startup target of a template entry.");
            if (TargetPolicy.HasReservedNamespace(id.Value))
                Err("CAT-TARGET-ID-NAMESPACE", $"{what} '{Show(id.Value)}' starts with a reserved namespace prefix; an id is the bare name the engine enumerated.");
            ScanShapes(id.Value, what, prose: false, (s, c, m) => r(s, c, $"{step}: {m}"));
            if (SecurityDenyList.TryMatchIdentifier(id.Value, out var cat))
                Err("CAT-SECURITY-WEAKENING", $"{what} '{Show(id.Value)}' belongs to a protected area ({cat}); no catalog entry may weaken security.");
        }

        // The EnabledState of a "Disable..." operation: disabled when applied/detected/verified, enabled when undone ("operations" lists both).
        void Direction(EnabledState state, string kind)
        {
            if (step == "operations" || !Enum.IsDefined(state)) return;
            var wanted = step == "undo" ? EnabledState.Enabled : EnabledState.Disabled;
            if (state != wanted) Err("CAT-OP-STATE-DIRECTION", $"{kind} must be {wanted} in {step}.");
        }

        switch (op)
        {
            case SetRegistryValue s:
                Target(s.Setting, "registry setting");
                if (!SecurityDenyList.TryMatchIdentifier(s.Setting.Value, out _))
                {
                    if (!EngineSettings.TryGetRegistryRange(s.Setting, out var range))
                        Err("CAT-REGISTRY-NOT-ALLOWLISTED", $"Registry setting '{Show(s.Setting.Value)}' is not an allow-listed engine setting.");
                    else if (!range.Contains(s.Value))
                        Err("CAT-VALUE-OUT-OF-RANGE", $"Value {s.Value} is outside {range.Min}..{range.Max} for '{s.Setting.Value}'.");
                }
                break;
            case SetServiceStartType s:
                Target(s.Service, "service");
                CheckEnum(s.StartType, "startType", (sev, c, m) => r(sev, c, $"{step}: {m}"));
                // apply: anything but Disabled turns it on; undo: Automatic* would start it with every boot (Manual, the usual default, is allowed)
                var turnsOn = step == "apply" ? s.StartType != ServiceStartType.Disabled : step == "undo" && s.StartType is ServiceStartType.Automatic or ServiceStartType.AutomaticDelayed;
                if (turnsOn && TargetPolicy.IsAttackSurface(s.Service.Value))
                    Err("CAT-ATTACK-SURFACE-ENABLE", $"service '{Show(s.Service.Value)}' is remote-access/attack-surface software; neither apply nor undo may turn it on or start it automatically.");
                break;
            case DisableScheduledTask t:
                Target(t.Task, "scheduled task");
                CheckEnum(t.State, "state", (sev, c, m) => r(sev, c, $"{step}: {m}"));
                Direction(t.State, "DisableScheduledTask");
                if (step == "undo" && t.State == EnabledState.Enabled && TargetPolicy.IsAttackSurface(t.Task.Value))
                    Err("CAT-ATTACK-SURFACE-ENABLE", $"undo must not enable attack-surface task '{Show(t.Task.Value)}'.");
                break;
            case DisableStartupEntry d:
                Target(d.Entry, "startup entry");
                CheckEnum(d.State, "state", (sev, c, m) => r(sev, c, $"{step}: {m}"));
                Direction(d.State, "DisableStartupEntry");
                if (step == "undo" && d.State == EnabledState.Enabled && TargetPolicy.IsAttackSurface(d.Entry.Value))
                    Err("CAT-ATTACK-SURFACE-ENABLE", $"undo must not enable attack-surface startup entry '{Show(d.Entry.Value)}'.");
                break;
            case RemoveAppPackage p:
                Target(p.Package, "app package");
                break;
            case CleanRegenerableLocation c:
                CheckEnum(c.Location, "location", (sev, code, m) => r(sev, code, $"{step}: {m}"));
                break;
            case SetPowerSetting p:
                CheckEnum(p.Source, "source", (sev, code, m) => r(sev, code, $"{step}: {m}"));
                if (Enum.IsDefined(p.Setting))
                {
                    var range = EngineSettings.PowerRange(p.Setting);
                    if (!range.Contains(p.Value)) Err("CAT-VALUE-OUT-OF-RANGE", $"Value {p.Value} is outside {range.Min}..{range.Max} for {p.Setting}.");
                }
                else Err("CAT-ENUM-INVALID", $"setting has undefined value {(int)p.Setting}.");
                break;
            case SetNetworkDns d:
                Target(d.Interface, "network interface");
                CheckEnum(d.Preset, "preset", (sev, code, m) => r(sev, code, $"{step}: {m}"));
                break;
            case SetWindowsOptionalFeature f:
                Target(f.Feature, "optional feature");
                CheckEnum(f.State, "state", (sev, code, m) => r(sev, code, $"{step}: {m}"));
                break;
            case RemoveProvisionedPackage p:
                Target(p.Package, "provisioned package");
                break;
            case UninstallMsiProduct m:
                Target(m.Product, "MSI product");
                CheckEnum(m.Scope, "scope", (sev, code, msg) => r(sev, code, $"{step}: {msg}"));
                break;
            case SetPerAppGpuPreference g:
                Target(g.App, "application");
                CheckEnum(g.Preference, "preference", (sev, code, msg) => r(sev, code, $"{step}: {msg}"));
                break;
            default:
                // unreachable: Operation.Kind is internal abstract, so the seven cases above are the whole hierarchy
                throw new InvalidOperationException("Operation type outside the closed set: " + op.Kind);
        }
    }

    // ---- text ----

    private static void LintText(string? text, string field, int max, bool prose, Report r)
    {
        if (string.IsNullOrWhiteSpace(text)) { r(LintSeverity.Error, "CAT-TEXT-EMPTY", $"{field} must not be empty."); return; }
        if (text.Length > max) r(LintSeverity.Error, "CAT-TEXT-TOO-LONG", $"{field} is longer than {max} characters.");
        // T17: plain text only, as an ALLOW-LIST of Unicode categories (see IsPlainChar). Markup characters, control, format (bidi
        // overrides, zero-width), line/paragraph separators, private-use, unassigned, surrogates and non-ASCII spaces are all rejected.
        var markRun = 0;
        foreach (var ch in text)
        {
            markRun = IsCombiningMark(ch) ? markRun + 1 : 0;
            if (!IsPlainChar(ch) || markRun > MaxCombiningMarkRun)
            {
                r(LintSeverity.Error, "CAT-TEXT-MARKUP", $"{field} contains a markup, control, format, invisible or otherwise non-plain character or too many stacked combining marks (U+{(int)ch:X4}); plain text only.");
                break;
            }
        }
        ScanShapes(text, field, prose, r);
    }

    /// <summary>
    /// Judgement call, documented: URLs, drive/UNC paths, script hosts and script/shortcut extensions are errors anywhere, because a
    /// catalog has no legitimate reason to show or carry them.
    /// ".exe"/".dll"/".sys" file names are an error in identifiers (no id is a file name) but only a warning in prose, where
    /// naming the program being switched off ("OneDrive.exe") can be legitimate.
    /// </summary>
    private static void ScanShapes(string? text, string field, bool prose, Report r)
    {
        if (string.IsNullOrEmpty(text)) return;
        if (UrlShape().IsMatch(text)) r(LintSeverity.Error, "CAT-TEXT-SUSPICIOUS", $"{field} looks like a URL.");
        if (PathShape().IsMatch(text)) r(LintSeverity.Error, "CAT-TEXT-SUSPICIOUS", $"{field} looks like a drive or UNC path.");
        if (ScriptShape().IsMatch(text)) r(LintSeverity.Error, "CAT-TEXT-SUSPICIOUS", $"{field} names a script host, command interpreter or script file.");
        if (BinaryShape().IsMatch(text)) r(prose ? LintSeverity.Warning : LintSeverity.Error, "CAT-TEXT-SUSPICIOUS", $"{field} names an executable or library file.");
    }

    // ---- helpers ----

    private static void CheckEnum<T>(T value, string what, Report r) where T : struct, Enum
    {
        if (!Enum.IsDefined(value)) r(LintSeverity.Error, "CAT-ENUM-INVALID", $"{what} has undefined value {Convert.ToInt64(value, CultureInfo.InvariantCulture)}.");
    }

    private static IEnumerable<Operation> AllOps(CatalogEntry e) =>
        new[] { e.Operations, e.Detect, e.Apply, e.Verify, e.Undo }.SelectMany(l => l ?? []).Where(o => o is not null);

    /// <summary>The target an operation acts on, as text.</summary>
    private static string TargetName(Operation op) => op switch
    {
        SetRegistryValue s => s.Setting.ToString(),
        SetServiceStartType s => s.Service.ToString(),
        DisableScheduledTask t => t.Task.ToString(),
        DisableStartupEntry d => d.Entry.ToString(),
        RemoveAppPackage p => p.Package.ToString(),
        CleanRegenerableLocation c => c.Location.ToString(),
        SetPowerSetting p => p.Setting + "/" + p.Source,
        SetNetworkDns d => d.Interface.ToString(),
        SetWindowsOptionalFeature f => f.Feature.ToString(),
        RemoveProvisionedPackage p => p.Package.ToString(),
        UninstallMsiProduct m => m.Product.ToString(),
        SetPerAppGpuPreference g => g.App.ToString(),
        _ => throw new InvalidOperationException("Operation type outside the closed set: " + op.Kind),
    };

    /// <summary>Kind plus target, case-insensitive (the OS treats ids case-insensitively): pairs apply with undo and finds duplicates.</summary>
    private static string TargetKey(Operation op) => op.Kind + "|" + TargetName(op).ToUpperInvariant();

    /// <summary>Service, task and startup-entry ids (the targets whose publisher the catalog cannot be trusted to declare).</summary>
    private static (string What, string? Id, bool AllowListed) NamedTarget(Operation op) => op switch
    {
        SetServiceStartType s => ("service", s.Service.Value, TargetPolicy.IsKnownThirdPartySafeService(s.Service.Value)),
        DisableScheduledTask t => ("scheduled task", t.Task.Value, TargetPolicy.IsKnownThirdPartySafeTask(t.Task.Value)),
        DisableStartupEntry d => ("startup entry", d.Entry.Value, true), // no allow-list: publisher and Microsoft/Windows-looking checks apply
        SetRegistryValue or RemoveAppPackage or CleanRegenerableLocation or SetPowerSetting
            or SetNetworkDns or SetWindowsOptionalFeature or RemoveProvisionedPackage or UninstallMsiProduct or SetPerAppGpuPreference => ("", null, true),
        _ => throw new InvalidOperationException("Operation type outside the closed set: " + op.Kind),
    };

    /// <summary>
    /// The plain-text allow-list: letters, marks, numbers, punctuation, symbols and the plain space U+0020, minus the four markup
    /// characters. Per UTF-16 code unit on purpose: surrogates (so astral characters and lone surrogates) are rejected, which keeps
    /// this predicate identical to the schema's plainText pattern under .NET regex (ECMA-262 'u' mode would be looser for astral
    /// characters, so this linter, not the schema, is the gate).
    /// </summary>
    private static bool IsPlainChar(char c) =>
        c == ' ' || (c is not ('<' or '>' or '&' or '`') && !IsInvisibleFiller(c) && CharUnicodeInfo.GetUnicodeCategory(c) is
            UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter or UnicodeCategory.ModifierLetter
            or UnicodeCategory.OtherLetter or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark
            or UnicodeCategory.DecimalDigitNumber or UnicodeCategory.LetterNumber or UnicodeCategory.OtherNumber
            or UnicodeCategory.ConnectorPunctuation or UnicodeCategory.DashPunctuation or UnicodeCategory.OpenPunctuation or UnicodeCategory.ClosePunctuation
            or UnicodeCategory.InitialQuotePunctuation or UnicodeCategory.FinalQuotePunctuation or UnicodeCategory.OtherPunctuation
            or UnicodeCategory.MathSymbol or UnicodeCategory.CurrencySymbol or UnicodeCategory.ModifierSymbol or UnicodeCategory.OtherSymbol);

    /// <summary>Characters that render as nothing (or as blank space) although they are letters, marks or symbols: hangul/halfwidth fillers, braille blank, grapheme joiner, variation selectors, Mongolian free variation selectors, Khmer inherent vowels.</summary>
    private static bool IsInvisibleFiller(char c) => (int)c is 0x034F or 0x115F or 0x1160 or 0x17B4 or 0x17B5 or 0x2800 or 0x3164 or 0xFFA0 or (>= 0x180B and <= 0x180D) or (>= 0xFE00 and <= 0xFE0F);

    private static bool IsCombiningMark(char c) =>
        CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark;

    /// <summary>Longest run of combining marks accepted after a base character (stacked marks can smear text over neighbouring lines).</summary>
    public const int MaxCombiningMarkRun = 3;

    /// <summary>Echo of untrusted text inside a finding: truncated, and every non-plain character (control, format, separators, markup) replaced.</summary>
    private static string Show(string? s)
    {
        if (s is null) return "<null>";
        var clean = new string(s.Select(c => IsPlainChar(c) ? c : '?').ToArray());
        return clean.Length > 60 ? clean[..60] + "..." : clean;
    }

    // \z, never $: "$" also matches before a trailing newline. No pattern has nested quantifiers over overlapping classes, so matching is linear.
    [GeneratedRegex(@"^[a-z0-9]+(-[a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SlugShape();

    [GeneratedRegex(@"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex EngineVersionShape();

    [GeneratedRegex(@"^(10|11)-[0-9]{2}H[12]\z", RegexOptions.CultureInvariant)]
    private static partial Regex FeatureVersionShape();

    [GeneratedRegex(@"\bhttps?\b|\bftp://|\bfile://|\bwww\.", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlShape();

    [GeneratedRegex(@"(?<![A-Za-z0-9])[A-Za-z]:[\\/]|(?<![A-Za-z0-9])\\\\[^\s\\]", RegexOptions.CultureInvariant)]
    private static partial Regex PathShape();

    [GeneratedRegex(@"\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\b|\.(ps1|psm1|bat|cmd|vbs|vbe|wsf|hta|scr|lnk|msi|reg|jar)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptShape();

    [GeneratedRegex(@"\.(exe|dll|sys)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BinaryShape();
}
