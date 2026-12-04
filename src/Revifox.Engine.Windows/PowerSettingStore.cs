using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

public sealed record PowerSettingObservation(
    bool Available,
    uint Value,
    bool PolicyControlled,
    string Fingerprint,
    string Detail = "");

public interface IPowerSettingStore
{
    PowerSettingObservation Read(PowerSettingKey setting, PowerSource source);
    AdapterResult Write(PowerSettingKey setting, PowerSource source, uint value);
}

/// <summary>
/// Documented Win32 <c>powrprof.dll</c> power-plan setting store supporting all five closed <see cref="PowerSettingKey"/>
/// members on AC and DC, with fail-closed Group Policy checks under <c>HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings</c>.
/// </summary>
public sealed class WindowsPowerSettingStore : IPowerSettingStore
{
    private static readonly Guid SubgroupProcessor = new("54533251-82be-4824-96c1-47b60b740d00");
    private static readonly Guid SettingProcMin = new("893dee8e-2bef-41e0-89c6-b55d0929964c");
    private static readonly Guid SettingProcMax = new("bc5038f7-23e0-4960-96da-33abaf5935ec");

    private static readonly Guid SubgroupVideo = new("7516b95f-f776-4464-8c53-06167f40cc99");
    private static readonly Guid SettingDisplayIdle = new("3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e");

    private static readonly Guid SubgroupSleep = new("238c9fa8-0aad-41ed-83f4-97be242c8f20");
    private static readonly Guid SettingSleepIdle = new("29f6c1db-86da-48c5-9fdb-f2b67b1f44da");

    private static readonly Guid SubgroupUsb = new("2a737441-1930-4402-8d77-b2bebba308a3");
    private static readonly Guid SettingUsbSuspend = new("48e6b7a6-50f5-4782-a5d4-53bb8f07e226");

    private static (Guid Subgroup, Guid Setting) MapGuids(PowerSettingKey key) => key switch
    {
        PowerSettingKey.ProcessorMinState => (SubgroupProcessor, SettingProcMin),
        PowerSettingKey.ProcessorMaxState => (SubgroupProcessor, SettingProcMax),
        PowerSettingKey.DisplayTimeoutSeconds => (SubgroupVideo, SettingDisplayIdle),
        PowerSettingKey.SleepTimeoutSeconds => (SubgroupSleep, SettingSleepIdle),
        PowerSettingKey.UsbSelectiveSuspend => (SubgroupUsb, SettingUsbSuspend),
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    public PowerSettingObservation Read(PowerSettingKey setting, PowerSource source)
    {
        if (!Enum.IsDefined(setting) || !Enum.IsDefined(source))
            return new(false, 0, false, StateSnapshot.NoFingerprint, "invalid power setting");

        var (subgroup, settingGuid) = MapGuids(setting);
        var (policyControlled, policyToken) = CheckPowerPolicy(settingGuid, source);

        if (PowerGetActiveScheme(IntPtr.Zero, out var schemePtr) != 0 || schemePtr == IntPtr.Zero)
            return new(false, 0, policyControlled, policyToken, "PowerGetActiveScheme failed");

        try
        {
            var scheme = Marshal.PtrToStructure<Guid>(schemePtr);
            var rc = source == PowerSource.Ac
                ? PowerReadACValueIndex(IntPtr.Zero, ref scheme, ref subgroup, ref settingGuid, out var val)
                : PowerReadDCValueIndex(IntPtr.Zero, ref scheme, ref subgroup, ref settingGuid, out val);
            if (rc != 0)
                return new(false, 0, policyControlled, $"scheme:{scheme:N},{policyToken}", $"PowerRead failed (rc={rc})");
            return new(true, val, policyControlled, $"scheme:{scheme:N},{policyToken}");
        }
        finally { LocalFree(schemePtr); }
    }

    public AdapterResult Write(PowerSettingKey setting, PowerSource source, uint value)
    {
        if (!Enum.IsDefined(setting) || !Enum.IsDefined(source))
            return AdapterResult.Failed("invalid power setting");

        var (subgroup, settingGuid) = MapGuids(setting);
        if (PowerGetActiveScheme(IntPtr.Zero, out var schemePtr) != 0 || schemePtr == IntPtr.Zero)
            return AdapterResult.Failed("PowerGetActiveScheme failed");

        try
        {
            var scheme = Marshal.PtrToStructure<Guid>(schemePtr);
            var rc = source == PowerSource.Ac
                ? PowerWriteACValueIndex(IntPtr.Zero, ref scheme, ref subgroup, ref settingGuid, value)
                : PowerWriteDCValueIndex(IntPtr.Zero, ref scheme, ref subgroup, ref settingGuid, value);
            if (rc != 0) return AdapterResult.Failed($"PowerWrite failed (rc={rc})");
            var applyRc = PowerSetActiveScheme(IntPtr.Zero, ref scheme);
            return applyRc == 0 ? AdapterResult.Ok : AdapterResult.Failed($"PowerSetActiveScheme failed (rc={applyRc})");
        }
        finally { LocalFree(schemePtr); }
    }

    private static (bool Controlled, string Token) CheckPowerPolicy(Guid settingGuid, PowerSource source)
    {
        var valueName = source == PowerSource.Ac ? "ACSettingIndex" : "DCSettingIndex";
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey($@"SOFTWARE\Policies\Microsoft\Power\PowerSettings\{settingGuid:D}", false);
            if (key is null) return (false, "policy:none");
            return key.GetValue(valueName) is not null ? (true, "policy:gpo") : (false, "policy:none");
        }
        catch
        {
            return (true, "policy:unreadable"); // fail closed
        }
    }

#pragma warning disable SYSLIB1054
    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerGetActiveScheme(IntPtr userRootPowerKey, out IntPtr activePolicyGuid);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerReadACValueIndex(IntPtr rootPowerKey, ref Guid schemeGuid, ref Guid subGroupGuid, ref Guid powerSettingGuid, out uint acValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerReadDCValueIndex(IntPtr rootPowerKey, ref Guid schemeGuid, ref Guid subGroupGuid, ref Guid powerSettingGuid, out uint dcValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerWriteACValueIndex(IntPtr rootPowerKey, ref Guid schemeGuid, ref Guid subGroupGuid, ref Guid powerSettingGuid, uint acValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerWriteDCValueIndex(IntPtr rootPowerKey, ref Guid schemeGuid, ref Guid subGroupGuid, ref Guid powerSettingGuid, uint dcValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerSetActiveScheme(IntPtr userRootPowerKey, ref Guid schemeGuid);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LocalFree(IntPtr hMem);
#pragma warning restore SYSLIB1054
}
