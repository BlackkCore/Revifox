using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Installer-package installs/removals from the Application log (MsiInstaller 11707 / 11724). Data fields are unnamed: #0 is "Product: NAME -- message".</summary>
public static class MsiInstallEventReader
{
    private const string XPath = "*[System[Provider[@Name='MsiInstaller'] and (EventID=11707 or EventID=11724)]]";
    private static readonly string[] Fields = ["#0"];

    public static ReaderResult<IReadOnlyList<TimelineEvent>> Read(IEventSource source, int maxEvents = 2000, string? profileDir = null) =>
        EventTimeline.Run(source, maxEvents, profileDir, new EventTimeline.Query("Application", XPath, Fields, Map));

    private static TimelineEvent? Map(EventRecordData e)
    {
        var kind = e.Id switch { 11707 => TimelineEventKind.SoftwareInstalled, 11724 => TimelineEventKind.SoftwareRemoved, _ => (TimelineEventKind?)null };
        return kind is { } k ? new TimelineEvent(EventTimeline.Utc(e), k, ProductName(EventTimeline.Value(e, 0)), null) : null;
    }

    /// <summary>"Product: Foo 1.0 -- Installation completed successfully." gives "Foo 1.0"; any other text is kept as is.</summary>
    public static string ProductName(string? message)
    {
        const string unknown = "Software (name unavailable)";
        if (message is null) return unknown;
        const string prefix = "Product: ";
        var s = message.StartsWith(prefix, StringComparison.Ordinal) ? message[prefix.Length..] : message;
        var cut = s.LastIndexOf(" -- ", StringComparison.Ordinal);
        s = (cut > 0 ? s[..cut] : s).Trim();
        return s.Length == 0 || s.StartsWith("-- ", StringComparison.Ordinal) ? unknown : s;
    }
}
