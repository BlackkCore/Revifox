namespace Revifox.Core;

public sealed record PowerState(bool? OnAc, int? BatteryPercent, bool? BatterySaver, string? PowerMode);
