using System.Runtime.InteropServices;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Power state from kernel32 <c>GetSystemPowerStatus</c> and powrprof <c>PowerGetEffectiveOverlayScheme</c>. Read-only; unknown values stay null.</summary>
public static class PowerStateReader
{
    // Only the all-zero GUID was observed on the dev PC (shown as Balanced, the Windows 11 default overlay name).
    // The other two names are widely reported but NOT observed here; every other GUID is shown raw rather than guessed.
    private static readonly Guid BestPowerEfficiency = new("961cc777-2547-4f9d-8174-7d86181b8a7a");
    private static readonly Guid BestPerformance = new("ded574b5-45a0-4f42-8737-46345c09c238");

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte AcLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag; // 1 = battery saver on
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

    [DllImport("powrprof.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerGetEffectiveOverlayScheme(out Guid overlay);

    public static ReaderResult<PowerState> Read()
    {
        try
        {
            if (!GetSystemPowerStatus(out var s)) return ReaderResult<PowerState>.NotAvailable();
            Guid? overlay = PowerGetEffectiveOverlayScheme(out var g) == 0 ? g : null;
            return ReaderResult<PowerState>.Ok(Interpret(s.AcLineStatus, s.BatteryFlag, s.BatteryLifePercent, s.SystemStatusFlag, overlay));
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
        {
            return ReaderResult<PowerState>.NotAvailable();
        }
    }

    /// <summary>Pure mapping of the raw Win32 values; AC 255 (unknown) → null, percent 255 or no system battery (flag 128) → null.</summary>
    public static PowerState Interpret(byte acLineStatus, byte batteryFlag, byte batteryPercent, byte saverFlag, Guid? overlay) => new(
        acLineStatus switch { 0 => false, 1 => true, _ => null },
        batteryFlag == 128 || batteryPercent > 100 ? null : batteryPercent,
        saverFlag switch { 0 => false, 1 => true, _ => null },
        overlay is { } o ? PowerModeName(o) : null);

    public static string PowerModeName(Guid overlay) =>
        overlay == Guid.Empty ? "Balanced"
        : overlay == BestPowerEfficiency ? "BestPowerEfficiency"
        : overlay == BestPerformance ? "BestPerformance"
        : overlay.ToString();
}
