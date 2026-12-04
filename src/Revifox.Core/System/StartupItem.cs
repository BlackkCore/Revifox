namespace Revifox.Core;

/// <summary>Stored as int in SQLite (startup_snapshot.source): append new values only, never reorder or renumber.</summary>
public enum StartupSource { RunKeyMachine, RunKeyUser, RunKey32, StartupFolderMachine, StartupFolderUser, ScheduledTaskLogon, ServiceAuto }

/// <summary>One program that starts with Windows. <see cref="Id"/> comes from <see cref="MakeId"/>; <see cref="CommandPath"/> should be passed through <see cref="PathPrivacy.Sanitize"/>.</summary>
public sealed record StartupItem(string Id, StartupSource Source, string Name, string? CommandPath, bool? Enabled, string? Publisher)
{
    /// <summary>Stable, case-folded id such as <c>hklm-run:onedrive</c>; contains only the source and the entry name (no user names).</summary>
    public static string MakeId(StartupSource source, string name) => $"{Prefix(source)}:{name}".ToLowerInvariant();

    private static string Prefix(StartupSource source) => source switch
    {
        StartupSource.RunKeyMachine => "hklm-run",
        StartupSource.RunKeyUser => "hkcu-run",
        StartupSource.RunKey32 => "hklm32-run",
        StartupSource.StartupFolderMachine => "startup-machine",
        StartupSource.StartupFolderUser => "startup-user",
        StartupSource.ScheduledTaskLogon => "task-logon",
        StartupSource.ServiceAuto => "service-auto",
        _ => throw new ArgumentOutOfRangeException(nameof(source)),
    };
}
