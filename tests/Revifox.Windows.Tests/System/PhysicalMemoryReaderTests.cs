using Revifox.Core;

namespace Revifox.Windows;

public class PhysicalMemoryReaderTests
{
    [Fact]
    public void Reports_a_positive_size_for_a_class_the_score_accepts()
    {
        var r = PhysicalMemoryReader.ReadTotalBytes();
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Data > 0);
        _ = HealthScoreHardware.RamClassFromGigabytes(r.Data / (1024.0 * 1024 * 1024));
    }

    // Same rule as the Probes native surface (M3 M-3): exact spelling, System32 only, blittable signature (int return, no marshalled bool).
    [Fact]
    public void Native_import_is_exact_spelling_system32_and_blittable()
    {
        var m = typeof(PhysicalMemoryReader).GetMethod("GlobalMemoryStatusEx", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        var dll = m.GetCustomAttributes(typeof(System.Runtime.InteropServices.DllImportAttribute), false).Cast<System.Runtime.InteropServices.DllImportAttribute>().Single();
        Assert.True(dll.ExactSpelling);
        Assert.Equal("kernel32.dll", dll.Value);
        var search = m.GetCustomAttributes(typeof(System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute), false).Cast<System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute>().Single();
        Assert.Equal(System.Runtime.InteropServices.DllImportSearchPath.System32, search.Paths);
        Assert.Equal(typeof(int), m.ReturnType);
        Assert.Null(m.ReturnParameter.GetCustomAttributes(typeof(System.Runtime.InteropServices.MarshalAsAttribute), false).SingleOrDefault());
    }
}
