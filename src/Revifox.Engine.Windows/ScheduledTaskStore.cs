using System.Collections.Frozen;
using System.Diagnostics;
using System.Xml.Linq;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

public sealed record ScheduledTaskObservation(
    bool Exists,
    EnabledState? State,
    string ActionCommand,
    bool PublisherIsMicrosoft,
    bool PolicyControlled,
    string Fingerprint);

public interface IScheduledTaskStore
{
    ScheduledTaskObservation? Probe(string taskId);
    AdapterResult SetEnabled(string taskId, EnabledState state);
}

/// <summary>
/// Engine-owned scheduled-task mapping and execution store (ENGINE-MUST 4: verbatim engine task IDs mapped to full
/// Task Scheduler paths in code; catalog never supplies a task path). Uses <c>%SystemRoot%\System32\schtasks.exe</c>
/// with <see cref="ProcessStartInfo.ArgumentList"/> (no shell).
/// </summary>
public sealed class WindowsScheduledTaskStore : IScheduledTaskStore
{
    private static readonly FrozenDictionary<string, string> DefaultTaskPaths =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["GoogleUpdateTaskMachineCore"] = @"\GoogleUpdateTaskMachineCore",
            ["GoogleUpdateTaskMachineUA"] = @"\GoogleUpdateTaskMachineUA",
            ["Consolidator"] = @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    private readonly IReadOnlyDictionary<string, string> _taskMap;

    public WindowsScheduledTaskStore(IReadOnlyDictionary<string, string>? extraTaskPaths = null)
    {
        if (extraTaskPaths is null || extraTaskPaths.Count == 0)
        {
            _taskMap = DefaultTaskPaths;
            return;
        }
        var merged = new Dictionary<string, string>(DefaultTaskPaths, StringComparer.OrdinalIgnoreCase);
        foreach (var kv in extraTaskPaths)
            if (!SecurityDenyList.IsProtected(kv.Key) && !SecurityDenyList.IsProtected(kv.Value))
                merged[kv.Key] = kv.Value;
        _taskMap = merged;
    }

    public ScheduledTaskObservation? Probe(string taskId)
    {
        if (string.IsNullOrWhiteSpace(taskId) || SecurityDenyList.IsProtected(taskId)) return null;
        if (!_taskMap.TryGetValue(taskId, out var taskPath) || SecurityDenyList.IsProtected(taskPath)) return null;

        var (exit, stdout, _) = RunSchtasks(["/Query", "/TN", taskPath, "/XML"]);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout)) return null;

        try
        {
            var doc = XDocument.Parse(stdout);
            var enabledText = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Enabled")?.Value;
            var enabled = !string.Equals(enabledText, "false", StringComparison.OrdinalIgnoreCase);
            var command = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value ?? "";
            var isMicrosoft = taskPath.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)
                || WindowsServiceControlStore.LooksLikeWindowsOrMicrosoftBinary(command);
            var fp = $"image:{WindowsServiceControlStore.HashToken(taskPath + "|" + command)},policy:none";
            return new(true, enabled ? EnabledState.Enabled : EnabledState.Disabled, command, isMicrosoft, PolicyControlled: false, fp);
        }
        catch
        {
            return null;
        }
    }

    public AdapterResult SetEnabled(string taskId, EnabledState state)
    {
        if (string.IsNullOrWhiteSpace(taskId) || SecurityDenyList.IsProtected(taskId))
            return AdapterResult.Failed("protected or invalid task id");
        if (!_taskMap.TryGetValue(taskId, out var taskPath) || SecurityDenyList.IsProtected(taskPath))
            return AdapterResult.NotApplicable("task id is not mapped by the engine");

        var flag = state == EnabledState.Disabled ? "/DISABLE" : "/ENABLE";
        var (exit, _, stderr) = RunSchtasks(["/Change", "/TN", taskPath, flag]);
        return exit == 0
            ? AdapterResult.Ok
            : AdapterResult.Failed($"schtasks failed (exit {exit}): {stderr.Trim()}");
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSchtasks(IReadOnlyList<string> args)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Could not start schtasks.exe.");
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(15_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "schtasks timed out");
        }
        return (proc.ExitCode, stdout, stderr);
    }
}
