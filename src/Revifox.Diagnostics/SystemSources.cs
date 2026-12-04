using Revifox.Core;
using Revifox.Windows;
using Revifox.Storage;

namespace Revifox.Diagnostics;

/// <summary>Size of the system drive; Windows access behind an interface so the scan is testable.</summary>
public sealed record DriveSpace(long TotalBytes, long FreeBytes);

public interface IDriveSpaceSource
{
    ReaderResult<DriveSpace> ReadSystemDrive();
}

public sealed class SystemDriveSpaceSource : IDriveSpaceSource
{
    public ReaderResult<DriveSpace> ReadSystemDrive()
    {
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory);
            if (string.IsNullOrEmpty(root)) return ReaderResult<DriveSpace>.NotAvailable();
            var d = new DriveInfo(root);
            return d is { IsReady: true, TotalSize: > 0 }
                ? ReaderResult<DriveSpace>.Ok(new DriveSpace(d.TotalSize, d.AvailableFreeSpace))
                : ReaderResult<DriveSpace>.NotAvailable();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return ReaderResult<DriveSpace>.ReadError();
        }
    }
}

/// <summary>The measurement conditions of a scan (spec section 6), or null when they cannot be read (then none are stored, never guessed).</summary>
public interface IConditionsSource
{
    MeasurementConditions? Read(DateTimeOffset nowUtc);
}

public sealed class SystemConditionsSource(IRegistryReader registry, IMeasurementReader store) : IConditionsSource
{
    public MeasurementConditions? Read(DateTimeOffset nowUtc)
    {
        var os = OsInfoReader.Read(registry);
        if (os.Status != SourceStatus.Ok || os.Data is null) return null;
        var power = PowerStateReader.Read();
        var updates = store.GetTimelineEvents()
            .Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc);
        // Conditions of "now": the servicing check looks at the boot this uptime belongs to.
        return ConditionsReader.Read(os.Data, power.Status == SourceStatus.Ok ? power.Data : new PowerState(null, null, null, null), updates, nowUtc - TimeSpan.FromSeconds(os.Data.UptimeSeconds));
    }
}
