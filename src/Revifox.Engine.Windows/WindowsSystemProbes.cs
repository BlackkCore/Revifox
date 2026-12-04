using System.Text.RegularExpressions;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Engine.Windows;

/// <summary>Free-space probe for <see cref="Preflight"/>. Fails closed (0 bytes) if the path or drive cannot be read.</summary>
public sealed class WindowsFreeSpaceProbe(string directoryPath) : IFreeSpaceProbe
{
    public long FreeBytes()
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(directoryPath));
            return string.IsNullOrEmpty(root) ? 0 : new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return 0;
        }
    }
}

/// <summary>Battery probe for <see cref="Preflight"/> reusing M2's <see cref="PowerStateReader"/>. Fails closed on unreadable status.</summary>
public sealed class WindowsBatteryProbe(Func<ReaderResult<PowerState>>? reader = null) : IBatteryProbe
{
    private readonly Func<ReaderResult<PowerState>> _reader = reader ?? PowerStateReader.Read;

    public BatteryStatus Read()
    {
        var result = _reader();
        if (result.Status != SourceStatus.Ok || result.Data is null)
            return new BatteryStatus(HasBattery: true, Percent: 0, OnCharger: false); // fail closed

        var hasBattery = result.Data.BatteryPercent is not null;
        return new BatteryStatus(
            HasBattery: hasBattery,
            Percent: result.Data.BatteryPercent ?? 100,
            OnCharger: result.Data.OnAc ?? !hasBattery);
    }
}

/// <summary>Snapshot of the host/Sandbox OS facts and fail-closed <see cref="PcProfile"/> built from M2 read-only readers.</summary>
public sealed record WindowsEnvironmentFacts(
    OsInfo? Os,
    string FeatureVersion,
    ManagedPcAssessment? ManagedAssessment,
    PcProfile Profile);

public static partial class WindowsPcEnvironment
{
    public static WindowsEnvironmentFacts Read(IRegistryReader? registry = null, Func<ReaderResult<bool>>? domainJoinApi = null, Func<ReaderResult<bool>>? mdmRegistrationApi = null)
    {
        var reg = registry ?? new WindowsRegistryReader();
        var osResult = OsInfoReader.Read(reg);
        var managedResult = ManagedPcReader.Read(reg, domainJoinApi ?? ManagedPcReader.NetDomainJoined, mdmRegistrationApi ?? ManagedPcReader.RegisteredWithManagement);
        var assessment = managedResult.Data is not null ? ManagedPcClassifier.Classify(managedResult.Data) : null;

        if (osResult.Status != SourceStatus.Ok || osResult.Data is null)
            return new(null, "", assessment, new PcProfile(null, null, assessment));

        var os = osResult.Data;
        var featureVersion = DeriveFeatureVersion(os);
        return new(os, featureVersion, assessment, PcProfile.From(os, assessment));
    }

    public static string DeriveFeatureVersion(OsInfo os)
    {
        ArgumentNullException.ThrowIfNull(os);
        return os.FeatureVersion;
    }
}
