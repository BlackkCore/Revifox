namespace Revifox.Core;

/// <summary>One observed boot. <see cref="BootTimeUtc"/> is a UTC instant (offset zero) by convention.</summary>
public sealed record BootRecord(
    DateTimeOffset BootTimeUtc,
    BootType Type,
    int? TotalMs,
    int? MainPathMs,
    int? PostBootMs,
    int? StartupAppCount);
