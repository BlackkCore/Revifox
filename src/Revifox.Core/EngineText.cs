using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>One outcome read back from the engine's canonical English wording: the resource key and the values it carries, exactly as written.</summary>
public sealed record EngineOutcomePart(string Key, IReadOnlyList<string> Args);

/// <summary>
/// The codec for the engine's human-readable outcomes. Journal notes and replies stay canonical English (they are authenticated records and
/// older journals already hold them); the app reads them back here and shows the user's language. Text that is not one of these is left alone.
/// A test drives the engine and fails when it writes wording that is missing here.
/// </summary>
public static class EngineText
{
    public static IReadOnlyList<(string Key, string Template)> Templates { get; } =
    [
        ("AlreadyDesired", "already in desired state"),
        ("RefusedAtApply", "refused at apply time: {0}"),
        ("VerificationFailed", "verification failed: {0}"),
        ("RefusedAtBoundary", "refused at mutation boundary: {0}"),
        ("ApplyFailed", "apply failed: {0}"),
        ("ApplyFailedReplaced", "apply failed and target was replaced: {0}"),
        ("ApplyFailedPartWay", "apply failed part-way: {0}"),
        ("RollbackGone", "rollback refused: target no longer exists"),
        ("RollbackReplaced", "rollback refused: target was replaced (fingerprint changed)"),
        ("RollbackPolicy", "rollback refused: now controlled by organizational policy"),
        ("RollbackRemoteAccess", "rollback refused: remote-access item is never re-enabled automatically"),
        ("RollbackRefused", "rollback refused: {0}"),
        ("RollbackRefusedAtBoundary", "rollback refused at mutation boundary: {0}"),
        ("RollbackDependency", "rollback refused because a dependency changed: {0}"),
        ("RolledBackVerify", "rolled back after failed verification"),
        ("RollbackNotRestored", "rollback did not restore the original"),
        ("AlreadyOriginalValue", "already at the original value"),
        ("ChangedAfterVerify", "changed again after verification failed"),

        ("StartingUndo", "starting undo"),
        ("BecameOriginal", "the value already became the original before undo"),
        ("AlreadyOriginal", "the value already is the original; marked as already reverted"),
        ("UndoNoEffect", "the undo did not take effect ({0})"),
        ("UndoNoEffectRetry", "the undo did not take effect ({0}); nothing changed, try again"),
        ("UndoNotRestored", "the undo did not restore the original: the system now holds {0}"),
        ("NoLongerApplicable", "no longer applicable: {0}"),
        ("KeptBeforeCheck", "the user chose to keep the current value before the change could be checked"),
        ("UserKept", "the user kept the current value"),
        ("KeptAsDecided", "kept the current value as you decided; nothing was changed"),
        ("KeepOnlyConflict", "only a change in conflict can be kept as it is (this one is {0})"),
        ("KeepOnlyConflictReply", "Only a change in conflict can be kept as it is (this one is {0})."),
        ("DryRunKeep", "Dry-run: would mark this conflicted change as kept."),
        ("NoAdapter", "the real adapter is not available in this build; nothing was changed"),
        ("BadDependencyChecks", "invalid dependency check configuration: {0}"),
        ("OnlyVerifiedUndo", "this change is {0}; only a verified change can be undone"),
        ("NoOriginal", "no original state was recorded for this change"),
        ("UnreadableEntry", "the journal entry could not be read back"),
        ("CannotBeUndone", "this change cannot be undone by Revifox"),
        ("WillNotTouch", "the journal entry targets something the engine will not touch: {0}"),
        ("NotRestorable", "the recorded original is not a restorable value: {0}"),
        ("CannotRead", "could not read the current state: {0}"),
        ("ItemGone", "the item no longer exists, so there is nothing to undo; it is never recreated"),
        ("ItemReplaced", "the item was replaced after the change (its fingerprint changed), so the undo no longer applies"),
        ("NotEnumerated", "the target is no longer enumerated by the engine, so the undo no longer applies"),
        ("PolicyControlled", "this setting is now controlled by organizational policy; it is never overridden"),
        ("RemoteAccessWithheld", "this is a remote-access item; Revifox never re-enables it. Turn it back on yourself in Windows if you need it."),
        ("ChangedSince", "Revifox set {0} on {1}, and the original was {2}, but the value is now {3}; it was changed since by Windows, you or another app (when is unknown). Keeping the current value; Advanced mode can restore anyway."),
        ("Restored", "restored the original {0}."),
        ("WouldRestore", "would restore the original {0}."),
        ("RestoredAnyway", "restored anyway at your request (the value was {0}, not the {1} Revifox set)."),
        ("WouldRestoreAnyway", "would restore anyway at your request (the value was {0}, not the {1} Revifox set)."),
        ("OtherAccountSkipped", "Per-user startup item belongs to another account and was skipped."),
        ("DependentSkipped", "Skipped undo because a dependent change in the reverse dependency chain could not be reverted."),

        ("RecoveryUnreadable", "The journal entry could not be read back."),
        ("RecoveryReplaced", "The target was replaced (fingerprint changed) during the interruption."),
        ("RecoveryPolicy", "The target became controlled by organizational policy during the interruption."),
        ("RecoveryNeitherAfterUndo", "The system holds neither the original nor the applied value after an interrupted undo."),
        ("RecoveryNeither", "The system holds neither the original nor the intended value."),
        ("RecoveryVerifyRefused", "Verification refused due to target change: {0}"),

        ("PreviewAlready", "dry-run: already in the desired state, nothing to do"),
        ("Preview", "dry-run: would {0}"),
        ("SetSetting", "set setting '{0}' to {1}"),
        ("SetService", "set service '{0}' to {1}"),
        ("SetTask", "set scheduled task '{0}' to {1}"),
        ("SetStartup", "set startup entry '{0}' to {1}"),
        ("RemoveApp", "remove app package '{0}' (the engine cannot undo this)"),
        ("CleanLocation", "clean regenerable location '{0}'"),
        ("SetPower", "set power setting '{0}' to {1}"),
        ("SetDns", "set IPv4 DNS on interface '{0}' to {1}"),
        ("SetFeature", "set Windows optional feature '{0}' to {1}"),
        ("RemoveProvisioned", "remove provisioned app package '{0}' for future accounts (the engine cannot undo this)"),
        ("UninstallMsi", "uninstall MSI product '{0}' (the engine cannot undo this)"),
        ("SetGpu", "set per-app GPU preference for '{0}' to {1}"),
    ];

    /// <summary>Sentences the engine appends to another outcome.</summary>
    private static readonly (string Key, string Template)[] Suffixes =
    [
        ("UndoRecommended", " Undo recommended: {0}."),
        ("CappedToManual", " It is restored to Manual rather than {0} because it is a remote-access service that Revifox never turns on automatically."),
    ];

    public static IReadOnlyList<(string Key, string Template)> All { get; } = [.. Templates, .. Suffixes];

    private static readonly (string Key, Regex Pattern)[] Heads = [.. Templates
        .OrderByDescending(t => Regex.Replace(t.Template, @"\{\d\}", "").Length)
        .Select(t => (t.Key, Pattern(t.Template)))];

    private static readonly (string Key, string Start, Regex Pattern)[] Tails = [.. Suffixes
        .Select(t => (t.Key, t.Template[..t.Template.IndexOf('{')], Pattern(t.Template)))];

    private static Regex Pattern(string template) =>
        new("^" + Regex.Replace(Regex.Escape(template), @"\\\{\d}", "(.*?)") + "$", RegexOptions.Singleline | RegexOptions.CultureInvariant);

    /// <summary>The outcome and any appended sentences, or null when the text is not wording the engine writes.</summary>
    public static IReadOnlyList<EngineOutcomePart>? Parse(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 2048) return null;
        foreach (var (key, start, pattern) in Tails)
        {
            var at = text.LastIndexOf(start, StringComparison.Ordinal);
            if (at <= 0 || pattern.Match(text[at..]) is not { Success: true } tail || Parse(text[..at]) is not { } head) continue;
            return [.. head, Part(key, tail)];
        }
        foreach (var (key, pattern) in Heads)
            if (pattern.Match(text) is { Success: true } match) return [Part(key, match)];
        return null;
    }

    private static EngineOutcomePart Part(string key, Match match) => new(key, [.. match.Groups.Cast<Group>().Skip(1).Select(g => g.Value)]);
}
