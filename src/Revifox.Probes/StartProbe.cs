namespace Revifox.Probes;

/// <summary>Time from process creation (as the OS recorded it) to the first line of <c>Main</c>, in milliseconds.</summary>
internal static class StartProbe
{
    /// <param name="creationTicks">100 ns ticks since 1601, the process creation time.</param>
    /// <param name="mainTicks">Same epoch, taken at the top of Main. A clock oddity (negative) is not a measurement: null.</param>
    public static double? Compute(long creationTicks, long mainTicks) => mainTicks >= creationTicks ? (mainTicks - creationTicks) / 10_000.0 : null;

    public static double? Measure(Native.FileTime atMain) =>
        Native.GetProcessTimes(Native.GetCurrentProcess(), out var created, out _, out _, out _) != 0 ? Compute(created.Ticks, atMain.Ticks) : null;
}
