namespace Revifox.Core;

/// <summary><see cref="IsSystemComponent"/> (SystemComponent=1) and <see cref="IsUpdate"/> (ParentKeyName/ReleaseType present) are flagged, not dropped, so consumers decide what to show.</summary>
public sealed record InstalledApp(string Id, string Name, string? Publisher, string? Version, DateTimeOffset? InstallDateUtc, bool IsMachineWide,
    bool IsSystemComponent = false, bool IsUpdate = false);
