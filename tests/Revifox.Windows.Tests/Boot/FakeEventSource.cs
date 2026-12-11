using Revifox.Core;

namespace Revifox.Windows.Tests;

/// <summary>Returns canned results per channel and records every query issued.</summary>
internal sealed class FakeEventSource(EventQueryResult system, EventQueryResult perf) : IEventSource
{
    public List<(string Channel, string XPath, string[] Fields, int MaxEvents)> Calls { get; } = [];

    public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents)
    {
        Calls.Add((channel, xpath, [.. dataFields], maxEvents));
        return channel == "System" ? system : perf;
    }
}
