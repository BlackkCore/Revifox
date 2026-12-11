using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Read-only reader over the Windows event log (newest first).</summary>
public sealed class WindowsEventSource : IEventSource
{
    /// <summary>True for a positional field spec (<c>#n</c>, n >= 0), which indexes the event's payload values in manifest order.</summary>
    public static bool TryParsePositional(string spec, out int index)
    {
        index = -1;
        return spec.StartsWith('#') && int.TryParse(spec.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out index);
    }

    public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents)
    {
        var events = new List<EventRecordData>();
        try
        {
            var query = new EventLogQuery(channel, PathType.LogName, xpath) { ReverseDirection = true };
            // EvtRender rejects positional XPath ("Data[1]"), so #n reads EventLogRecord.Properties (works for EventData and UserData).
            var named = dataFields.Where(f => !TryParsePositional(f, out _)).ToList();
            var selector = named.Count == 0 ? null : new EventLogPropertySelector(named.Select(f => $"Event/EventData/Data[@Name='{f}']").ToList());

            using var reader = new EventLogReader(query);
            while (events.Count < maxEvents && reader.ReadEvent() is { } record)
            {
                using (record)
                {
                    // An event without a timestamp is unusable for boot history; skip it rather than invent a time.
                    if (record.TimeCreated is not { } time) continue;

                    var logRecord = (EventLogRecord)record;
                    var raw = selector is null ? [] : logRecord.GetPropertyValues(selector);
                    var values = new string?[dataFields.Count];
                    for (int i = 0, n = 0; i < values.Length; i++)
                    {
                        var v = TryParsePositional(dataFields[i], out var pos)
                            ? (pos < logRecord.Properties.Count ? logRecord.Properties[pos].Value : null)
                            : (n < raw.Count ? raw[n++] : null);
                        values[i] = v is null ? null : Convert.ToString(v, CultureInfo.InvariantCulture);
                    }

                    events.Add(new EventRecordData(record.Id, record.ProviderName ?? "", new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero), values));
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            return new EventQueryResult(SourceStatus.AccessDenied, []);
        }
        catch (EventLogNotFoundException)
        {
            return new EventQueryResult(SourceStatus.LogMissing, []);
        }
        catch (EventLogException)
        {
            // Service stopped, or a log or query this Windows version rejects: unknown, not empty, and never a crash.
            return new EventQueryResult(SourceStatus.ReadError, []);
        }

        return new EventQueryResult(SourceStatus.Ok, events);
    }
}
