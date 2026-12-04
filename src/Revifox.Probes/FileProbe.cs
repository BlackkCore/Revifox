using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Revifox.Probes;

/// <summary>
/// Creates, writes, reads and deletes 200 small files in a folder of its own and reports the total time plus the 95th-percentile read latency.
/// Reads are unbuffered (FILE_FLAG_NO_BUFFERING, sector-aligned buffer) and writes are write-through, so the latency is the drive's and not the file cache's.
/// If the temp drive refuses that (e.g. a network or FAT volume) the probe fails honestly instead of falling back to a cached read.
/// </summary>
internal static unsafe class FileProbe
{
    public const int FileCount = 200, FileBytes = 4096;
    private const FileOptions NoBuffering = (FileOptions)0x20000000;

    public static bool TryRun(string tempRoot, out double totalMs, out double p95ReadMs)
    {
        totalMs = p95ReadMs = 0;
        string? dir = null;
        void* buffer = null;
        try
        {
            dir = Path.Combine(tempRoot, "RevifoxProbe-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            buffer = NativeMemory.AlignedAlloc(FileBytes, 4096);
            var span = new Span<byte>(buffer, FileBytes);
            span.Fill(0xA5);

            var latencies = new List<double>(FileCount);
            var clock = Stopwatch.StartNew();
            for (var i = 0; i < FileCount; i++)
            {
                using var h = File.OpenHandle(Path.Combine(dir, i + ".tmp"), FileMode.CreateNew, FileAccess.Write, FileShare.None, FileOptions.WriteThrough);
                RandomAccess.Write(h, span, 0);
            }
            for (var i = 0; i < FileCount; i++)
            {
                using var h = File.OpenHandle(Path.Combine(dir, i + ".tmp"), FileMode.Open, FileAccess.Read, FileShare.None, NoBuffering);
                var t0 = Stopwatch.GetTimestamp();
                var read = RandomAccess.Read(h, span, 0);
                latencies.Add(Stopwatch.GetElapsedTime(t0).TotalMilliseconds);
                if (read != FileBytes) return false;
            }
            for (var i = 0; i < FileCount; i++) File.Delete(Path.Combine(dir, i + ".tmp"));
            totalMs = clock.Elapsed.TotalMilliseconds;
            p95ReadMs = ProbeOutput.Percentile(latencies, 0.95) ?? 0;
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return false;
        }
        finally
        {
            if (buffer != null) NativeMemory.AlignedFree(buffer);
            try { if (dir != null) Directory.Delete(dir, recursive: true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }
}
