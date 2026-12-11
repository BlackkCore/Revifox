using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Engine.Windows;

/// <summary>
/// Real Windows <see cref="IDependencyProbe"/>. Fails closed: unreadable, alternate-admin
/// unknown hive, or ambiguous state returns <see cref="DependencyPresence.Unknown"/>, never <see cref="DependencyPresence.Absent"/>.
/// </summary>
public sealed class WindowsDependencyProbe(
    IRegistryReader? registry = null,
    Func<ReaderResult<PowerState>>? powerReader = null,
    string? callerUserSid = null,
    string? engineUserSid = null) : IDependencyProbe
{
    private readonly IRegistryReader _registry = registry ?? new WindowsRegistryReader();
    private readonly Func<ReaderResult<PowerState>> _powerReader = powerReader ?? PowerStateReader.Read;
    private readonly string? _callerUserSid = callerUserSid;
    private readonly string? _engineUserSid = engineUserSid;

    public DependencyPresence Probe(DependencyCheck check) => check switch
    {
        DependencyCheck.PrintersInstalled => ProbePrinters(),
        DependencyCheck.BluetoothAdapter => ProbeBluetooth(),
        DependencyCheck.SearchDependents => ProbeSearchDependents(),
        DependencyCheck.BatteryPresent => ProbeBattery(),
        _ => DependencyPresence.Unknown,
    };

    private DependencyPresence ProbePrinters()
    {
        var keys = _registry.SubKeyNames(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control\Print\Printers");
        return keys.Status switch
        {
            SourceStatus.Ok => keys.Data.Count > 0 ? DependencyPresence.Present : DependencyPresence.Absent,
            SourceStatus.NotAvailable => DependencyPresence.Absent,
            _ => DependencyPresence.Unknown,
        };
    }

    private DependencyPresence ProbeBluetooth()
    {
        var bth = _registry.SubKeyNames(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Enum\BTH");
        if (bth.Status == SourceStatus.Ok && bth.Data.Count > 0) return DependencyPresence.Present;
        var radio = _registry.SubKeyNames(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices");
        if (radio.Status == SourceStatus.Ok && radio.Data.Count > 0) return DependencyPresence.Present;
        if (bth.Status is SourceStatus.AccessDenied or SourceStatus.ReadError
            || radio.Status is SourceStatus.AccessDenied or SourceStatus.ReadError)
            return DependencyPresence.Unknown;
        return DependencyPresence.Absent;
    }

    private DependencyPresence ProbeSearchDependents()
    {
        // Classic Outlook / Mail profiles rely on Windows Search for instant search; fail closed if unreadable or wrong-account.
        ReaderResult<IReadOnlyList<string>> office;
        if (!string.IsNullOrWhiteSpace(_callerUserSid)
            && !string.IsNullOrWhiteSpace(_engineUserSid)
            && !string.Equals(_callerUserSid, _engineUserSid, StringComparison.OrdinalIgnoreCase))
        {
            // Never inspect the alternate administrator's HKCU: query HKU\<callerUserSid> explicitly, and fail closed if not loaded.
            var hiveRoot = _registry.SubKeyNames(RegistryHive.Users, RegistryView.Registry64, _callerUserSid);
            if (hiveRoot.Status != SourceStatus.Ok) return DependencyPresence.Unknown;
            office = _registry.SubKeyNames(RegistryHive.Users, RegistryView.Registry64, $@"{_callerUserSid}\SOFTWARE\Microsoft\Office\16.0\Outlook\Profiles");
        }
        else if (_callerUserSid is null && !string.IsNullOrWhiteSpace(_engineUserSid))
        {
            // Caller SID unknown when engine user is known: fail closed instead of assuming HKCU belongs to requester.
            return DependencyPresence.Unknown;
        }
        else
        {
            office = _registry.SubKeyNames(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Office\16.0\Outlook\Profiles");
        }

        if (office.Status == SourceStatus.Ok && office.Data.Count > 0) return DependencyPresence.Present;
        if (office.Status is SourceStatus.AccessDenied or SourceStatus.ReadError) return DependencyPresence.Unknown;
        return DependencyPresence.Absent;
    }

    private DependencyPresence ProbeBattery()
    {
        var state = _powerReader();
        if (state.Status != SourceStatus.Ok || state.Data is null) return DependencyPresence.Unknown;
        return state.Data.BatteryPercent is not null ? DependencyPresence.Present : DependencyPresence.Absent;
    }
}
