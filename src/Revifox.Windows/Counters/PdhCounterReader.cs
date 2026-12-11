using System.Runtime.InteropServices;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Reads performance counters through PDH (pdh.dll, P/Invoke, Native-AOT safe, read-only). Counter paths are English
/// (<c>PdhAddEnglishCounter</c>), so they work on every display language, wildcards included: a wildcard counter is read with
/// <c>PdhGetFormattedCounterArray</c> instead of <c>PdhExpandWildCardPath</c>, which would need localized names.
/// </summary>
public sealed class PdhCounterReader : ICounterSource
{
    /// <summary>Hard cap on the time spent sampling; the sample count is reduced to fit.</summary>
    public const int MaxTotalMs = 15_000;

    /// <summary>PDH_FMT_DOUBLE | PDH_FMT_NOCAP100: without NOCAP100 PDH clamps percentage counters to 100, flattening turbo/boost readings (% Processor Utility, % Processor Performance can exceed 100).</summary>
    public const uint FormatFlags = Native.PDH_FMT_DOUBLE | Native.PDH_FMT_NOCAP100;

    /// <summary>The wait between samples, capped so a single sample cannot exceed <see cref="MaxTotalMs"/>.</summary>
    public static int EffectiveInterval(int intervalMs) => Math.Min(intervalMs, MaxTotalMs);

    /// <summary>Number of samples that fit the cap (at least 1).</summary>
    public static int PlanSamples(int samples, int intervalMs)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(samples);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(intervalMs);
        return (int)Math.Clamp(Math.Min(samples, MaxTotalMs / (long)intervalMs), 1, samples);
    }

    /// <summary>No valid sample is <see cref="SourceStatus.NotAvailable"/>, never an empty Ok.</summary>
    public static CounterSeries ToSeries(string path, IReadOnlyList<double> values)
        => new(path, values.Count > 0 ? SourceStatus.Ok : SourceStatus.NotAvailable, values);

    internal delegate uint ArrayCall(ref uint size, ref uint count, IntPtr buffer);

    /// <summary>
    /// The PDH two-call pattern: ask for the size, allocate, fetch. The required size can grow between the two calls (new instances, e.g. GPU
    /// processes), so a fetch that again answers PDH_MORE_DATA is retried ONCE with the newly reported size. Returns an HGlobal buffer the caller must
    /// free, or <see cref="IntPtr.Zero"/> when nothing could be fetched.
    /// </summary>
    internal static IntPtr FetchArray(ArrayCall call, out uint count)
    {
        uint size = 0;
        count = 0;
        if (call(ref size, ref count, IntPtr.Zero) != Native.PDH_MORE_DATA || size == 0) return IntPtr.Zero;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var buffer = Marshal.AllocHGlobal((int)size);
            var status = call(ref size, ref count, buffer);
            if (status == 0) return buffer;
            Marshal.FreeHGlobal(buffer);
            if (status != Native.PDH_MORE_DATA || size == 0) break;
        }
        count = 0;
        return IntPtr.Zero;
    }

    /// <remarks>Instance names in the returned paths are raw (GPU "pid_...", disks "0 C:"): aggregate them before any persistence.</remarks>
    public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default)
    {
        samples = PlanSamples(samples, intervalMs);
        intervalMs = EffectiveInterval(intervalMs);
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) return ReaderResult<IReadOnlyList<CounterSeries>>.NotAvailable([]);

        if (Native.PdhOpenQueryW(null, IntPtr.Zero, out var query) != 0) return ReaderResult<IReadOnlyList<CounterSeries>>.NotAvailable([]);
        try
        {
            var states = counterPaths.Select(p => new PathState(p, Native.PdhAddEnglishCounterW(query, p, IntPtr.Zero, out var h) == 0 ? h : IntPtr.Zero)).ToList();

            // Rate counters need a baseline collection; the first value is read after one interval.
            if (Native.PdhCollectQueryData(query) == 0)
            {
                for (var i = 0; i < samples; i++)
                {
                    if (ct.WaitHandle.WaitOne(intervalMs)) ct.ThrowIfCancellationRequested();
                    if (Native.PdhCollectQueryData(query) != 0) continue;
                    foreach (var s in states.Where(s => s.Counter != IntPtr.Zero)) s.Read();
                }
            }
            return ReaderResult<IReadOnlyList<CounterSeries>>.Ok(states.SelectMany(s => s.ToSeries()).ToList());
        }
        finally
        {
            _ = Native.PdhCloseQuery(query);
        }
    }

    private sealed class PathState(string path, IntPtr counter)
    {
        public IntPtr Counter { get; } = counter;
        private readonly bool _wildcard = path.Contains('*');
        private readonly Dictionary<string, List<double>> _values = new(); // instance name ("" when single) -> samples, first-seen order
        private readonly List<string> _order = new();

        public void Read()
        {
            if (_wildcard) ReadArray(); else ReadSingle();
        }

        private void Add(string instance, double v)
        {
            if (!double.IsFinite(v)) return;
            if (!_values.TryGetValue(instance, out var list)) { _values[instance] = list = new(); _order.Add(instance); }
            list.Add(v);
        }

        private void ReadSingle()
        {
            if (Native.PdhGetFormattedCounterValue(Counter, FormatFlags, out _, out var v) == 0 && IsValid(v.CStatus)) Add("", v.DoubleValue);
        }

        private void ReadArray()
        {
            var counter = Counter;
            var buffer = FetchArray((ref uint size, ref uint count, IntPtr buf) => Native.PdhGetFormattedCounterArrayW(counter, FormatFlags, ref size, ref count, buf), out var count);
            if (buffer == IntPtr.Zero) return;
            try
            {
                for (var i = 0; i < count; i++)
                {
                    var item = buffer + i * Native.ItemSize; // PDH_FMT_COUNTERVALUE_ITEM_W on x64: name ptr, status, padding, double
                    if (!IsValid((uint)Marshal.ReadInt32(item, Native.ItemStatusOffset))) continue;
                    var name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(item));
                    if (name is null) continue;
                    Add(name, BitConverter.Int64BitsToDouble(Marshal.ReadInt64(item, Native.ItemValueOffset)));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        // PDH_CSTATUS_VALID_DATA = 0, PDH_CSTATUS_NEW_DATA = 1.
        private static bool IsValid(uint status) => status <= 1;

        public IEnumerable<CounterSeries> ToSeries()
        {
            if (_order.Count == 0) { yield return PdhCounterReader.ToSeries(path, []); yield break; }
            foreach (var instance in _order)
                yield return PdhCounterReader.ToSeries(_wildcard ? path.Replace("(*)", "(" + instance + ")", StringComparison.Ordinal) : path, _values[instance]);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PdhFmtCounterValue
    {
        public uint CStatus;
        public double DoubleValue; // the union is 8 bytes; only the double member is used
    }

    private static class Native
    {
        public const uint PDH_FMT_DOUBLE = 0x00000200;
        public const uint PDH_FMT_NOCAP100 = 0x00008000;
        public const uint PDH_MORE_DATA = 0x800007D2;
        public const int ItemSize = 24, ItemStatusOffset = 8, ItemValueOffset = 16;

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhOpenQueryW(string? dataSource, IntPtr userData, out IntPtr query);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhAddEnglishCounterW(IntPtr query, string fullCounterPath, IntPtr userData, out IntPtr counter);

        [DllImport("pdh.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhCollectQueryData(IntPtr query);

        [DllImport("pdh.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhGetFormattedCounterValue(IntPtr counter, uint format, out uint type, out PdhFmtCounterValue value);

        [DllImport("pdh.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhGetFormattedCounterArrayW(IntPtr counter, uint format, ref uint bufferSize, ref uint itemCount, IntPtr buffer);

        [DllImport("pdh.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint PdhCloseQuery(IntPtr query);
    }
}
