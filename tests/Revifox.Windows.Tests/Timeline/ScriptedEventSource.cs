using Revifox.Core;

namespace Revifox.Windows.Tests;

/// <summary>Answers each query with a canned result chosen by channel and records every query issued.</summary>
internal sealed class ScriptedEventSource(Func<string, EventQueryResult> answer) : IEventSource
{
    public List<(string Channel, string XPath, string[] Fields, int MaxEvents)> Calls { get; } = [];

    public static ScriptedEventSource Always(EventQueryResult r) => new(_ => r);

    public static ScriptedEventSource Ok(params EventRecordData[] events) => Always(new EventQueryResult(SourceStatus.Ok, events));

    public static ScriptedEventSource Status(SourceStatus s) => Always(new EventQueryResult(s, []));

    public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents)
    {
        Calls.Add((channel, xpath, [.. dataFields], maxEvents));
        return answer(channel);
    }

    public static EventRecordData Ev(int id, string provider, string utc, params string?[] values) =>
        new(id, provider, DateTimeOffset.Parse(utc, System.Globalization.CultureInfo.InvariantCulture), values);
}
