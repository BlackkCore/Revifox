namespace Revifox.Windows;

/// <summary>
/// Field specs: <c>Name</c> (named EventData value) or <c>#n</c> (n-th payload value, 0-based, in manifest order; works for unnamed
/// EventData and for UserData payloads). Missing values are null.
/// </summary>
public interface IEventSource
{
    EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents);
}
