namespace Revifox.Probes;

/// <summary>
/// Responsiveness probes (spec section 22): <c>start</c>, <c>file</c> or <c>window</c>. Prints one line (see <see cref="ProbeOutput"/>), exit 0; exit 2 and <c>error=code</c> on failure.
/// Touches nothing outside its own temp folder; reads no user data.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        Native.GetSystemTimePreciseAsFileTime(out var atMain);
        if (args.Length != 1) return Fail("usage");
        switch (args[0])
        {
            case "start":
                return StartProbe.Measure(atMain) is { } start ? Ok(start) : Fail("start");
            case "file":
                return FileProbe.TryRun(Path.GetTempPath(), out var total, out var p95) ? Ok(total, p95) : Fail("file");
            case "window":
                return WindowProbe.Measure() is { } window ? Ok(window) : Fail(WindowProbe.Failure);
            default:
                return Fail("usage");
        }
    }

    private static int Ok(double ms, double? p95 = null)
    {
        Console.Out.WriteLine(ProbeOutput.Format(ms, p95));
        return 0;
    }

    private static int Fail(string code)
    {
        Console.Out.WriteLine("error=" + code);
        return 2;
    }
}
