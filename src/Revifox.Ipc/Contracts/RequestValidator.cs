using System.Text.RegularExpressions;

namespace Revifox.Ipc.Contracts;

/// <summary>Hard limits of the protocol. Every size is checked before the memory for it is allocated.</summary>
public static class IpcLimits
{
    public const int ProtocolVersion = 6;
    public const int MaxRequestBytes = 32 * 1024;
    public const int MaxReplyBytes = 1024 * 1024;
    public const int NonceBytes = 32;
    public const int MaxEntriesPerBatch = 32;
    public const int MaxParametersPerBatch = 32;
    public const int MaxOpIndex = 63;
    public const int MaxIdLength = 64;
    public const int MaxJsonDepth = 8;
    public const int MaxStatusChanges = 200;
    public const int MaxMetricsPerSafePlan = 6;
    public const int MaxStartupTargetsPerBatch = 8;
    public const int MaxGpuTargetsPerBatch = 4;
    public const int MaxRunItems = 128;
}

/// <summary>
/// Shape validation of a parsed request: the first gate, run before any lookup or execution. It only answers "is this the right shape";
/// whether an id exists, was enumerated or is in range is the engine's decision (RequestHandler). The result is a closed
/// <see cref="ErrorCode"/>: no part of the request is ever put into a reply.
/// </summary>
public static partial class RequestValidator
{
    public static bool IsNonce(string? s) =>
        s is { Length: 44 } && Convert.TryFromBase64String(s, new byte[IpcLimits.NonceBytes + 3], out var n) && n == IpcLimits.NonceBytes
        && Convert.ToBase64String(Convert.FromBase64String(s)) == s;

    public static bool IsEntryId(string? s) => s is { Length: > 0 and <= IpcLimits.MaxIdLength } && EntrySlug().IsMatch(s);

    public static bool IsBatchId(string? s) => s is { Length: > 0 and <= IpcLimits.MaxIdLength } && SafeId().IsMatch(s);

    /// <summary>Shape of a <c>StartupTargetToken</c> (scope prefix, lowercase slug, 12 hex): only a well-formed token is looked up, and lookup is by comparison, never by decoding.</summary>
    public static bool IsStartupToken(string? s) => s is { Length: > 0 and <= Revifox.Core.StartupTargetToken.MaxLength } && StartupToken().IsMatch(s);

    /// <summary>Shape of a preview digest: exactly 64 lowercase hex characters (SHA-256).</summary>
    public static bool IsDigest(string? s) => s is { Length: 64 } && s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    public static bool IsChangeId(string? s) => s is { Length: > 0 and <= IpcLimits.MaxIdLength + 12 } && ChangeIdShape().IsMatch(s);

    public static ErrorCode? Validate(IpcRequest? r)
    {
        if (r is null || !Enum.IsDefined(r.Kind) || r.Seq < 1 || !IsNonce(r.Nonce)) return ErrorCode.Malformed;
        var bodies = new object?[] { r.Hello, r.ApplyBatch, r.UndoChange, r.GetStatus, r.Cancel, r.PlanSafeFixes, r.PlanBatch, r.PlanRevertAll, r.RevertAll, r.KeepCurrent, r.PlanUndoRun, r.UndoRun, r.RefreshCatalog };
        var expected = (int)r.Kind;   // body order above is the RequestKind order
        for (var i = 0; i < bodies.Length; i++)
            if ((bodies[i] is not null) != (i == expected)) return ErrorCode.Malformed;

        return r.Kind switch
        {
            RequestKind.Hello => r.Hello!.ProtocolVersion == IpcLimits.ProtocolVersion ? null : ErrorCode.Malformed,
            RequestKind.ApplyBatch => ValidateApply(r.ApplyBatch!),
            RequestKind.UndoChange => IsChangeId(r.UndoChange!.ChangeId) ? null : ErrorCode.Malformed,
            RequestKind.GetStatus => r.GetStatus!.BatchId is null || IsBatchId(r.GetStatus.BatchId) ? null : ErrorCode.Malformed,
            RequestKind.Cancel => IsBatchId(r.Cancel!.BatchId) ? null : ErrorCode.Malformed,
            RequestKind.PlanSafeFixes => ValidatePlanSafeFixes(r.PlanSafeFixes!),
            RequestKind.PlanBatch => r.PlanBatch!.Run is null ? ValidateApply(r.PlanBatch) : ErrorCode.Malformed,
            RequestKind.PlanRevertAll => IsBatchId(r.PlanRevertAll!.RequestId) ? null : ErrorCode.Malformed,
            RequestKind.RevertAll => IsBatchId(r.RevertAll!.RequestId) ? null : ErrorCode.Malformed,
            RequestKind.KeepCurrent => IsChangeId(r.KeepCurrent!.ChangeId) ? null : ErrorCode.Malformed,
            RequestKind.PlanUndoRun => ValidateUndoRun(r.PlanUndoRun!, preview: true),
            RequestKind.UndoRun => ValidateUndoRun(r.UndoRun!, preview: false),
            RequestKind.RefreshCatalog => ValidateRefreshCatalog(r.RefreshCatalog!),
            _ => ErrorCode.Malformed,
        };
    }

    /// <summary>Largest decoded freshness file. Real ones are well under 2 KiB; a catalog or any other large blob never fits here.</summary>
    public const int MaxCatalogMetadataBytes = 8 * 1024;

    public static bool TryDecodeCatalogMetadata(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is not { Length: > 0 } || text.Length > (MaxCatalogMetadataBytes + 2) / 3 * 4) return false;
        var buffer = new byte[MaxCatalogMetadataBytes];
        if (!Convert.TryFromBase64String(text, buffer, out var written) || written == 0) return false;
        bytes = buffer[..written];
        return true;
    }

    public static ErrorCode? ValidateRefreshCatalog(RefreshCatalogBody b) =>
        TryDecodeCatalogMetadata(b.Timestamp, out _) && TryDecodeCatalogMetadata(b.Revocations, out _) && (b.KeyList is null || TryDecodeCatalogMetadata(b.KeyList, out _)) ? null : ErrorCode.Malformed;

    /// <summary>A preview carries no digest; the real request must carry the one it was shown.</summary>
    public static ErrorCode? ValidateUndoRun(UndoRunBody b, bool preview) =>
        IsBatchId(b.RunId) && IsBatchId(b.RequestId) && (preview ? b.PlanDigest is null : IsDigest(b.PlanDigest)) ? null : ErrorCode.Malformed;

    // Every item of the batch must be one of the declared items.
    private static bool IsRun(RunDeclaration run, ApplyBatchBody b)
    {
        if (run.Items is null) return IsBatchId(run.RunId);
        if (run.RunId is not null || run.Items.Count is < 1 or > IpcLimits.MaxRunItems) return false;
        var items = new HashSet<(string, string?)>();
        if (!run.Items.All(i => i is not null && IsEntryId(i.EntryId) && (i.Token is null || IsStartupToken(i.Token))
                && (i.Path is null || (i.Token is null && Revifox.Core.GpuExecutablePath.IsWellFormed(i.Path))) && items.Add((i.EntryId, i.Key)))) return false;
        return ItemsOf(b).All(i => items.Contains((i.EntryId, i.Token)));
    }

    /// <summary>The items a batch applies, as a run declares them.</summary>
    public static IEnumerable<(string EntryId, string? Token)> ItemsOf(ApplyBatchBody b) =>
        b.EntryIds.Select(id => (id, b.StartupTargets?.FirstOrDefault(t => t.EntryId == id)?.Token
            ?? (b.GpuTargets?.FirstOrDefault(t => t.EntryId == id) is { } g ? "gpu:" + g.Path.ToUpperInvariant() : null)));

    public static ErrorCode? ValidatePlanSafeFixes(PlanSafeFixesBody b)
    {
        if (!IsBatchId(b.BatchId) || b.ActionableMetrics is null) return ErrorCode.Malformed;
        if (b.ActionableMetrics.Count > IpcLimits.MaxMetricsPerSafePlan) return ErrorCode.Malformed;
        if (b.Intent is { } intent
            && (!Enum.IsDefined(intent.Level)
                || !ValidPreferenceKeys(intent.ProtectedEntryIds, IsEntryId)
                || !ValidPreferenceKeys(intent.ProtectedStartupTokens, IsStartupToken)
                || !ValidPreferenceKeys(intent.DismissedKeys, IsDismissedKey)
                || intent.ProtectedEntryIds.Count + intent.ProtectedStartupTokens.Count + intent.DismissedKeys.Count > 256))
            return ErrorCode.Malformed;
        var seen = new HashSet<WireMetricKind>();
        foreach (var m in b.ActionableMetrics)
        {
            if (!Enum.IsDefined(m) || !seen.Add(m)) return ErrorCode.Malformed;
        }
        return null;

        static bool ValidPreferenceKeys(IReadOnlyList<string>? keys, Func<string?, bool> validate) =>
            keys is { Count: <= 256 } && keys.All(validate) && keys.Distinct(StringComparer.OrdinalIgnoreCase).Count() == keys.Count;

        static bool IsDismissedKey(string? key) => IsEntryId(key) || IsStartupToken(key)
            || (key?.StartsWith("BOOT.STARTUP:", StringComparison.OrdinalIgnoreCase) == true && IsStartupToken(key[13..]));
    }

    public static ErrorCode? ValidateApply(ApplyBatchBody b)
    {
        if (!IsBatchId(b.BatchId) || b.EntryIds is null || b.ApprovedEntryIds is null || b.Parameters is null) return ErrorCode.Malformed;
        if (b.EntryIds.Count is < 1 or > IpcLimits.MaxEntriesPerBatch || b.ApprovedEntryIds.Count > IpcLimits.MaxEntriesPerBatch) return ErrorCode.Malformed;
        if (b.Parameters.Count > IpcLimits.MaxParametersPerBatch) return ErrorCode.Malformed;
        if (!b.EntryIds.All(IsEntryId) || !b.ApprovedEntryIds.All(IsEntryId)) return ErrorCode.Malformed;
        var ids = b.EntryIds.ToHashSet(StringComparer.Ordinal);
        if (ids.Count != b.EntryIds.Count) return ErrorCode.Malformed;                                   // listed twice
        if (b.ApprovedEntryIds.Distinct(StringComparer.Ordinal).Count() != b.ApprovedEntryIds.Count || !b.ApprovedEntryIds.All(ids.Contains)) return ErrorCode.Malformed;
        if (b.AcceptedWarningEntryIds is { } accepted
            && (accepted.Count > IpcLimits.MaxEntriesPerBatch || accepted.Distinct(StringComparer.Ordinal).Count() != accepted.Count || !accepted.All(a => a is not null && ids.Contains(a)))) return ErrorCode.Malformed;
        if (b.StartupTargets is { } targets)
        {
            if (targets.Count > IpcLimits.MaxStartupTargetsPerBatch) return ErrorCode.Malformed;
            var bound = new HashSet<string>(StringComparer.Ordinal);
            foreach (var t in targets)
                if (t is null || !IsEntryId(t.EntryId) || !ids.Contains(t.EntryId) || !IsStartupToken(t.Token) || !bound.Add(t.EntryId)) return ErrorCode.Malformed;
        }
        if (b.GpuTargets is { } gpuTargets)
        {
            if (gpuTargets.Count > IpcLimits.MaxGpuTargetsPerBatch) return ErrorCode.Malformed;
            var chosen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var t in gpuTargets)
                if (t is null || !IsEntryId(t.EntryId) || !ids.Contains(t.EntryId) || !Revifox.Core.GpuExecutablePath.IsWellFormed(t.Path) || !chosen.Add(t.EntryId)
                    || b.StartupTargets?.Any(s => s.EntryId == t.EntryId) == true) return ErrorCode.Malformed;
        }
        if (b.PreviewDigests is { } digests)
        {
            if (digests.Count > IpcLimits.MaxEntriesPerBatch) return ErrorCode.Malformed;
            var digested = new HashSet<string>(StringComparer.Ordinal);
            foreach (var d in digests)
                if (d is null || !IsEntryId(d.EntryId) || !ids.Contains(d.EntryId) || !IsDigest(d.Digest) || !digested.Add(d.EntryId)) return ErrorCode.Malformed;
        }
        if (b.Run is { } run && !IsRun(run, b)) return ErrorCode.Malformed;
        var seen = new HashSet<(string, int)>();
        foreach (var p in b.Parameters)
        {
            if (p is null || !IsEntryId(p.EntryId) || !ids.Contains(p.EntryId) || p.OpIndex is < 0 or > IpcLimits.MaxOpIndex || !seen.Add((p.EntryId, p.OpIndex)))
                return ErrorCode.InvalidParameter;
        }
        return null;
    }

    // \z, never $ ("$" also matches before a trailing newline); no nested quantifiers.
    [GeneratedRegex(@"^[a-z0-9]+(-[a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex EntrySlug();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeId();

    [GeneratedRegex(@"^(hkcu|hklm|hklm32)\.[a-z0-9_-]{1,60}\.[0-9a-f]{12}\z", RegexOptions.CultureInvariant)]
    private static partial Regex StartupToken();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[0-9]{1,9}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ChangeIdShape();
}
