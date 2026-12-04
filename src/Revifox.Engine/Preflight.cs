namespace Revifox.Engine;

/// <summary>Bytes the batch needs (spec section 17 "Insufficient disk space"): the journal itself, a restore point, quarantine for user files, and a safety margin.</summary>
public sealed record PreflightRequest(long JournalBytes, long RestorePointBytes, long QuarantineBytes, long MarginBytes)
{
    public long Total => JournalBytes + RestorePointBytes + QuarantineBytes + MarginBytes;
}

public readonly record struct BatteryStatus(bool HasBattery, int Percent, bool OnCharger);

/// <summary>Injected probes (pure interfaces here; the Windows implementations are later). No OS call lives in the engine core.</summary>
public interface IFreeSpaceProbe { long FreeBytes(); }
public interface IBatteryProbe { BatteryStatus Read(); }

/// <summary>
/// Pre-flight result. <see cref="CanStart"/> is false when the journal itself would not fit ("an entry that can't be journalled is never applied")
/// or the battery is low without a charger. A short restore point or quarantine does not stop the batch: the caller falls back
/// (no restore point flow, hold back quarantine-requiring items and suggest regenerable cleanup first).
/// </summary>
public sealed record PreflightResult(bool CanStart, bool RestorePointFits, bool QuarantineFits, bool BatteryOk, IReadOnlyList<string> Issues);

public interface IPreflight
{
    PreflightResult Check(PreflightRequest request);
}

public sealed class Preflight(IFreeSpaceProbe space, IBatteryProbe battery, int minBatteryPercent = 20) : IPreflight
{
    public PreflightResult Check(PreflightRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.JournalBytes < 0 || request.RestorePointBytes < 0 || request.QuarantineBytes < 0 || request.MarginBytes < 0)
            throw new ArgumentOutOfRangeException(nameof(request), "Byte counts cannot be negative.");
        var free = space.FreeBytes();
        var b = battery.Read();
        var issues = new List<string>();

        var journalFits = free >= request.JournalBytes + request.MarginBytes;
        var restoreFits = free >= request.JournalBytes + request.RestorePointBytes + request.MarginBytes;
        var quarantineFits = free >= request.Total;
        var batteryOk = !b.HasBattery || b.OnCharger || b.Percent >= minBatteryPercent;

        if (!journalFits) issues.Add("Not enough free disk space to record the changes safely; nothing will be changed.");
        else if (!restoreFits) issues.Add("Not enough free disk space for a restore point; continuing without one if you agree.");
        else if (!quarantineFits) issues.Add("Not enough free disk space to keep removed files for 7 days; those items are held back.");
        if (!batteryOk) issues.Add($"Battery is below {minBatteryPercent}% and the charger is not connected; plug in before applying changes.");

        return new PreflightResult(journalFits && batteryOk, restoreFits, quarantineFits, batteryOk, issues);
    }
}
