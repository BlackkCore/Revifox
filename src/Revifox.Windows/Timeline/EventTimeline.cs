using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Shared plumbing of the event-log timeline readers: run queries, map events, merge statuses honestly.</summary>
internal static class EventTimeline
{
    /// <param name="Map">Returns null for an event that is not a timeline event (e.g. a failed install that has no kind).</param>
    internal sealed record Query(string Channel, string XPath, string[] Fields, Func<EventRecordData, TimelineEvent?> Map);

    /// <summary>
    /// Ok when at least one query worked (events of the failed queries are missing, not invented); otherwise AccessDenied if any query
    /// was denied, else NotAvailable (log missing). Result is sorted oldest first. <paramref name="profileDir"/> is the test seam of
    /// <see cref="PathPrivacy.Sanitize"/> (null = current user profile).
    /// </summary>
    internal static ReaderResult<IReadOnlyList<TimelineEvent>> Run(IEventSource source, int maxEvents, string? profileDir, params Query[] queries) =>
        RunDetailed(source, maxEvents, profileDir, queries).Result;

    /// <summary>Same as <see cref="Run"/>, plus the status of each query in the order given (so a caller can tell which log failed).</summary>
    internal static (ReaderResult<IReadOnlyList<TimelineEvent>> Result, IReadOnlyList<SourceStatus> QueryStatuses) RunDetailed(
        IEventSource source, int maxEvents, string? profileDir, params Query[] queries)
    {
        var statuses = new List<SourceStatus>(queries.Length);
        var events = new List<TimelineEvent>();
        var anyOk = false;
        var anyDenied = false;
        foreach (var q in queries)
        {
            var r = source.Query(q.Channel, q.XPath, q.Fields, maxEvents);
            statuses.Add(r.Status);
            if (r.Status != SourceStatus.Ok)
            {
                anyDenied |= r.Status == SourceStatus.AccessDenied;
                continue;
            }

            anyOk = true;
            foreach (var e in r.Events)
            {
                // Choke point: no event text (Title/Detail) leaves a reader without PathPrivacy.Sanitize.
                if (q.Map(e) is { } t) events.Add(t with { Title = Cap(PathPrivacy.Sanitize(t.Title, profileDir)), Detail = t.Detail is null ? null : Cap(PathPrivacy.Sanitize(t.Detail, profileDir)) });
            }
        }

        if (!anyOk)
        {
            return (anyDenied ? ReaderResult<IReadOnlyList<TimelineEvent>>.Denied([]) : ReaderResult<IReadOnlyList<TimelineEvent>>.NotAvailable([]), statuses);
        }

        events.Sort(static (a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
        return (ReaderResult<IReadOnlyList<TimelineEvent>>.Ok(events), statuses);
    }

    /// <summary>Longest event text kept; the event log is attacker-writable by any standard-user process, so Title/Detail are capped (threat model, residual risks).</summary>
    internal const int MaxTextLength = 256;

    /// <summary>Cuts to <see cref="MaxTextLength"/> chars (never inside a surrogate pair) and appends an ellipsis when it cut.</summary>
    internal static string Cap(string text)
    {
        if (text.Length <= MaxTextLength) return text;
        var n = char.IsHighSurrogate(text[MaxTextLength - 1]) ? MaxTextLength - 1 : MaxTextLength;
        return text[..n] + "…";
    }

    internal static string? Value(EventRecordData e, int i) =>
        i < e.Values.Count && !string.IsNullOrWhiteSpace(e.Values[i]) ? e.Values[i]!.Trim() : null;

    internal static DateTimeOffset Utc(EventRecordData e) => e.TimeCreatedUtc.ToUniversalTime();
}
