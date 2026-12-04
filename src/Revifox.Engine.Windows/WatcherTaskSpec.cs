using System.Xml;
using System.Xml.Linq;
using Revifox.Core;

namespace Revifox.Engine.Windows;

public sealed record TaskXmlAuditResult(bool IsCompliant, IReadOnlyList<string> Violations)
{
    public static TaskXmlAuditResult Compliant { get; } = new(true, []);
}

/// <summary>
/// Generates and security-audits the Windows Task Scheduler XML for <c>Revifox.Watcher.exe</c>
/// (spec §10, §14, §21; threats T3, T19; M7-3).
/// </summary>
public static class WatcherTaskSpec
{
    public const string TaskName = @"\Revifox\RevifoxWatcher";
    public const string LocalServiceSid = "S-1-5-19";
    public const string LocalSystemSid = "S-1-5-18";

    /// <summary>Audits a Task Scheduler XML definition against all M7-3 / T3 / T19 security and performance invariants.</summary>
    public static TaskXmlAuditResult AuditTaskXml(string xmlContent, IReadOnlyList<string>? trustedInstallRoots = null)
    {
        if (string.IsNullOrWhiteSpace(xmlContent))
            return new TaskXmlAuditResult(false, ["Task XML is empty."]);

        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
            };
            using var reader = XmlReader.Create(new StringReader(xmlContent), settings);
            doc = XDocument.Load(reader);
        }
        catch (Exception ex) when (ex is XmlException or InvalidOperationException)
        {
            return new TaskXmlAuditResult(false, ["Task XML failed safe parsing: " + ex.Message]);
        }

        var violations = new List<string>();
        var ns = doc.Root?.Name.Namespace ?? XNamespace.None;

        // 1. Exec command must point strictly to Revifox.Watcher.exe inside Program Files (T3).
        var exec = doc.Descendants(ns + "Exec").FirstOrDefault();
        var command = exec?.Element(ns + "Command")?.Value?.Trim();
        var arguments = exec?.Element(ns + "Arguments")?.Value?.Trim() ?? "";

        if (string.IsNullOrEmpty(command))
        {
            violations.Add("Task XML is missing Exec/Command.");
        }
        else
        {
            var mode = AppPaths.DetectRuntimeMode(command, trustedInstallRoots);
            if (mode != RuntimeMode.Installed)
                violations.Add("Watcher task command must live under a trusted Program Files install root.");
            if (!string.Equals(Path.GetFileName(command), "Revifox.Watcher.exe", StringComparison.OrdinalIgnoreCase))
                violations.Add("Watcher task command must target Revifox.Watcher.exe.");
        }

        // 2. Arguments must lock the watcher into --installed mode (never --db, T4/T6).
        if (!string.Equals(arguments, "--installed", StringComparison.Ordinal))
            violations.Add("Watcher task arguments must be exactly '--installed' (never '--db').");

        // 3. Principal must be LOCAL SERVICE (S-1-5-19) with LeastPrivilege (spec §14).
        // Note: Windows Task Scheduler omits <RunLevel> when exporting a task with the default LeastPrivilege level.
        var principal = doc.Descendants(ns + "Principal").FirstOrDefault();
        var userId = principal?.Element(ns + "UserId")?.Value?.Trim();
        var runLevel = principal?.Element(ns + "RunLevel")?.Value?.Trim();
        if (!string.Equals(userId, LocalServiceSid, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(userId, @"NT AUTHORITY\LOCAL SERVICE", StringComparison.OrdinalIgnoreCase))
        {
            violations.Add("Watcher task principal must run as LOCAL SERVICE (S-1-5-19) by default.");
        }
        if (!string.IsNullOrEmpty(runLevel) && !string.Equals(runLevel, "LeastPrivilege", StringComparison.Ordinal))
            violations.Add("Watcher task RunLevel must be LeastPrivilege.");

        // 4. Boot trigger must be delayed >= 2 minutes so watcher never inflates boot time (spec §10, T19).
        var bootTrigger = doc.Descendants(ns + "BootTrigger").FirstOrDefault();
        var delayText = bootTrigger?.Element(ns + "Delay")?.Value?.Trim();
        if (bootTrigger is null || string.IsNullOrEmpty(delayText) || !TryParseIsoDuration(delayText, out var delay) || delay < TimeSpan.FromMinutes(2))
            violations.Add("Watcher task must have a BootTrigger with Delay >= PT2M.");

        // 5. Settings: low priority (>= 7), hard ExecutionTimeLimit <= PT5M, IgnoreNew, battery-aware.
        var settingsEl = doc.Root?.Element(ns + "Settings");
        if (settingsEl is null)
        {
            violations.Add("Task XML is missing Settings element.");
        }
        else
        {
            // Windows Task Scheduler omits <Priority> when exporting a task with the default priority 7 (below normal).
            var priorityText = settingsEl.Element(ns + "Priority")?.Value?.Trim();
            var priority = string.IsNullOrEmpty(priorityText) ? 7 : (int.TryParse(priorityText, out var parsedPriority) ? parsedPriority : -1);
            if (priority < 7)
                violations.Add("Watcher task Priority must be >= 7 (below normal / low priority).");

            var limitText = settingsEl.Element(ns + "ExecutionTimeLimit")?.Value?.Trim();
            if (string.IsNullOrEmpty(limitText) || !TryParseIsoDuration(limitText, out var limit) || limit <= TimeSpan.Zero || limit > TimeSpan.FromMinutes(5))
                violations.Add("Watcher task ExecutionTimeLimit must be set and <= PT5M.");

            if (!string.Equals(settingsEl.Element(ns + "MultipleInstancesPolicy")?.Value?.Trim(), "IgnoreNew", StringComparison.Ordinal))
                violations.Add("Watcher task MultipleInstancesPolicy must be IgnoreNew.");

            // M6: allow measuring boots on laptop battery while preserving WakeToRun=false, low priority (>=7) and ExecutionTimeLimit (<=PT5M).
            if (string.Equals(settingsEl.Element(ns + "WakeToRun")?.Value?.Trim(), "true", StringComparison.OrdinalIgnoreCase))
                violations.Add("Watcher task WakeToRun must be false.");
        }

        return violations.Count == 0 ? TaskXmlAuditResult.Compliant : new TaskXmlAuditResult(false, violations);
    }

    private static bool TryParseIsoDuration(string text, out TimeSpan duration)
    {
        try
        {
            duration = XmlConvert.ToTimeSpan(text);
            return true;
        }
        catch (FormatException)
        {
            duration = default;
            return false;
        }
    }
}
