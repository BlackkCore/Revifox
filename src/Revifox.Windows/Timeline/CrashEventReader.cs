using System.Globalization;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// App crashes (Application Error 1000, Application log) and system crashes (BugCheck 1001 from WER-SystemErrorReporting and
/// Kernel-Power 41, System log). Only the app's file name and exception details are read, never its path (it can contain a profile folder).
/// A single blue screen normally logs both 1001 and 41; they stay two timeline events of different kinds.
/// </summary>
public static class CrashEventReader
{
    private const string AppXPath = "*[System[Provider[@Name='Application Error'] and EventID=1000]]";
    private static readonly string[] AppFields = ["AppName", "AppVersion", "ExceptionCode", "ModuleName"];

    private const string SystemXPath =
        "*[System[(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)]]";
    // #0 is "0x... (params)" for 1001 and the numeric BugcheckCode for Kernel-Power 41.
    private static readonly string[] SystemFields = ["#0"];

    /// <param name="maxEvents">
    /// Applies per query, not in total: the Application log and the System log are each read up to <paramref name="maxEvents"/>, so up to 2x events can come back.
    /// </param>
    /// <remarks>
    /// Status is Ok when at least one of the two logs could be read. If the other one was unreadable (access denied or missing) its crashes are simply
    /// absent, so with Ok an absence of app crashes or blue screens is not proof that none happened (partial failure; the result does not say which log failed).
    /// </remarks>
    public static ReaderResult<IReadOnlyList<TimelineEvent>> Read(IEventSource source, int maxEvents = 2000, string? profileDir = null) =>
        ReadDetailed(source, maxEvents, profileDir).Result;

    /// <summary>The merged result of <see cref="Read"/> plus the status of each log, so "app log unreadable" and "no app crashes" can be told apart.</summary>
    public sealed record Detailed(ReaderResult<IReadOnlyList<TimelineEvent>> Result, SourceStatus ApplicationLog, SourceStatus SystemLog);

    public static Detailed ReadDetailed(IEventSource source, int maxEvents = 2000, string? profileDir = null)
    {
        var (result, statuses) = EventTimeline.RunDetailed(source, maxEvents, profileDir,
            new EventTimeline.Query("Application", AppXPath, AppFields, MapApp),
            new EventTimeline.Query("System", SystemXPath, SystemFields, MapSystem));
        return new Detailed(result, statuses[0], statuses[1]);
    }

    private static TimelineEvent? MapApp(EventRecordData e)
    {
        if (e.Id != 1000) return null;
        var parts = new List<string>(3);
        if (EventTimeline.Value(e, 1) is { } version) parts.Add($"version {version}");
        if (EventTimeline.Value(e, 2) is { } code) parts.Add($"exception {(code.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? code : "0x" + code)}");
        if (EventTimeline.Value(e, 3) is { } module) parts.Add($"in {module}");
        return new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.AppCrash, $"{EventTimeline.Value(e, 0) ?? "An app"} crashed",
            parts.Count == 0 ? null : string.Join(", ", parts));
    }

    private static TimelineEvent? MapSystem(EventRecordData e)
    {
        var first = EventTimeline.Value(e, 0);
        switch (e.Id)
        {
            case 1001:
                // Same shape as Kernel-Power 41 below: 0x + 8 upper-case hex digits; an unparseable token is dropped rather than shown raw.
                var token = first?.Split(' ', 2)[0];
                if (token is not null && token.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) token = token[2..];
                var stop = long.TryParse(token, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code) ? $"Stop code 0x{code:X8}" : null;
                return new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.BlueScreen, "Blue screen", stop);
            case 41:
                var detail = long.TryParse(first, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n != 0 ? $"Stop code 0x{n:X8}" : null;
                return new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.UnexpectedShutdown, "Unexpected shutdown", detail);
            default:
                return null;
        }
    }
}
