using Revifox.Core;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Revifox.Engine.Windows.V1;

/// <summary>
/// Genuine measured gaming performance snapshot captured from real Windows DXGI Present ETW events.
/// Never invented or estimated: when fewer than 30 real frames are observed, <see cref="IsAvailable"/> is false.
/// </summary>
public sealed record GamingBenchmarkSnapshot(
    bool IsAvailable,
    string ProcessName,
    int FrameCount,
    double DurationSeconds,
    double AverageFps,
    double OnePercentLowFps,
    double AverageFrameTimeMs,
    double P99FrameTimeMs,
    double StutterPercent,
    DateTimeOffset CapturedAtUtc,
    string StatusNote)
{
    public static GamingBenchmarkSnapshot Unavailable(string? note = null) =>
        new(false, "", 0, 0, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow, note ?? RuntimeText.T("gfx.unavailable", "Unavailable — run a game during capture to record real DXGI frame times."));
}

/// <summary>
/// Captures real DirectX / DXGI Present frame timestamps directly from Windows ETW
/// (<c>Microsoft-Windows-DXGI</c>, GUID <c>{CA11C036-0102-4A2D-A6AD-F03CFED5D3C9}</c>),
/// the same kernel telemetry source used by PresentMon.
/// Requires Administrator privileges (standard for Revifox). Never invents or estimates FPS.
/// </summary>
public sealed class DxgiFrameTimeCapture : IDisposable
{
    private static readonly Guid DxgiProviderGuid = new("CA11C036-0102-4A2D-A6AD-F03CFED5D3C9");
    private const ushort DxgiPresentStartEventId = 42;
    private const ushort DxgiPresentMpoStartEventId = 55;
    private const int MinimumFramesForValidSample = 30;

    private static readonly HashSet<string> ExcludedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "dwm", "explorer", "Revifox.App", "SearchHost", "StartMenuExperienceHost",
        "ShellExperienceHost", "TextInputHost", "ApplicationFrameHost", "LockApp", "System", "Idle",
    };

    private readonly string _sessionName = "RevifoxDxgiCapture_" + Guid.NewGuid().ToString("N")[..8];
    private readonly ConcurrentDictionary<uint, List<long>> _timestampsByPid = new();
    private readonly ConcurrentDictionary<uint, string> _processNamesByPid = new();
    private readonly double _ticksToMs = 1000.0 / Stopwatch.Frequency;
    private ulong _sessionHandle;
    private ulong _traceHandle = InvalidTraceHandle;
    private Thread? _consumerThread;
    private EventRecordCallback? _pinnedCallback;
    private DateTimeOffset _startedAtUtc;
    private bool _running;

    public bool IsRunning => _running;

    public bool Start(out string statusMessage)
    {
        if (_running)
        {
            statusMessage = RuntimeText.T("dx.running", "Frame-time capture is already running.");
            return true;
        }

        _timestampsByPid.Clear();
        _processNamesByPid.Clear();
        _startedAtUtc = DateTimeOffset.UtcNow;

        // Allocate EVENT_TRACE_PROPERTIES + session name buffer (256 WCHARs)
        const int nameChars = 256;
        var propsSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>() + (nameChars * 2);
        var propsPtr = Marshal.AllocHGlobal(propsSize);
        try
        {
            for (var i = 0; i < propsSize; i++) Marshal.WriteByte(propsPtr, i, 0);

            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)propsSize,
                    Guid = Guid.NewGuid(),
                    ClientContext = 1, // QPC timestamps
                    Flags = WnodeFlagTracedGuid,
                },
                BufferSize = 64,
                MinimumBuffers = 4,
                MaximumBuffers = 32,
                LogFileMode = EventTraceRealTimeMode,
                FlushTimer = 1,
                LoggerNameOffset = (uint)Marshal.SizeOf<EVENT_TRACE_PROPERTIES>(),
            };
            Marshal.StructureToPtr(props, propsPtr, false);

            var startErr = StartTraceW(out _sessionHandle, _sessionName, propsPtr);
            if (startErr != 0)
            {
                statusMessage = RuntimeText.T("dx.session", "ETW DXGI session unavailable (Win32 error {0}).", startErr);
                return false;
            }

            var guid = DxgiProviderGuid;
            var enableErr = EnableTraceEx2(_sessionHandle, ref guid, EventControlCodeEnableProvider, TraceLevelInformation, ulong.MaxValue, 0, 0, IntPtr.Zero);
            if (enableErr != 0)
            {
                StopSessionInternal();
                statusMessage = RuntimeText.T("dx.provider", "Unable to enable the Microsoft-Windows-DXGI provider (Win32 error {0}).", enableErr);
                return false;
            }

            _pinnedCallback = OnEventRecord;
            var logfile = new EVENT_TRACE_LOGFILEW
            {
                LoggerName = _sessionName,
                // Request raw QPC timestamps matching Wnode.ClientContext = 1 and Stopwatch.Frequency on all CPUs.
                ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord | ProcessTraceModeRawTimestamp,
                EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_pinnedCallback),
            };

            _traceHandle = OpenTraceW(ref logfile);
            if (_traceHandle == InvalidTraceHandle)
            {
                StopSessionInternal();
                statusMessage = RuntimeText.T("dx.trace", "Unable to open the real-time ETW trace (Win32 error {0}).", Marshal.GetLastWin32Error());
                return false;
            }

            _running = true;
            var handleToProcess = _traceHandle;
            _consumerThread = new Thread(() =>
            {
                try
                {
                    var handles = new[] { handleToProcess };
                    _ = ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
                }
                catch { }
            })
            {
                IsBackground = true,
                Name = "Revifox-DXGI-ETW",
            };
            _consumerThread.Start();
            statusMessage = RuntimeText.T("dx.capturing", "Capturing live DXGI frame times...");
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(propsPtr);
        }
    }

    public GamingBenchmarkSnapshot StopAndSummarize()
    {
        if (!_running)
            return GamingBenchmarkSnapshot.Unavailable();

        _running = false;
        StopSessionInternal();
        if (_traceHandle != InvalidTraceHandle)
        {
            _ = CloseTrace(_traceHandle);
            _traceHandle = InvalidTraceHandle;
        }
        var consumerExited = true;
        try { consumerExited = _consumerThread?.Join(TimeSpan.FromSeconds(2)) ?? true; } catch { }
        _consumerThread = null;
        if (consumerExited) _pinnedCallback = null;

        var durationSec = Math.Max(0.1, (DateTimeOffset.UtcNow - _startedAtUtc).TotalSeconds);

        // Select the non-system process with the highest count of real DXGI Present frames
        uint bestPid = 0;
        string bestName = "";
        List<long>? bestStamps = null;
        foreach (var kv in _timestampsByPid)
        {
            List<long> copy;
            lock (kv.Value) copy = [.. kv.Value];
            if (copy.Count < MinimumFramesForValidSample) continue;
            var procName = _processNamesByPid.TryGetValue(kv.Key, out var cached) && !string.IsNullOrEmpty(cached)
                ? cached
                : TryGetProcessName((int)kv.Key);
            if (string.IsNullOrEmpty(procName) || ExcludedSystemProcesses.Contains(procName)) continue;
            if (bestStamps is null || copy.Count > bestStamps.Count)
            {
                bestPid = kv.Key;
                bestName = procName;
                bestStamps = copy;
            }
        }

        if (bestStamps is null || bestStamps.Count < MinimumFramesForValidSample)
            return GamingBenchmarkSnapshot.Unavailable("Unavailable — fewer than 30 real DirectX/DXGI frames were captured.");

        bestStamps.Sort();
        var frameTimesMs = new List<double>(bestStamps.Count - 1);
        for (var i = 1; i < bestStamps.Count; i++)
        {
            var dtMs = (bestStamps[i] - bestStamps[i - 1]) * _ticksToMs;
            if (dtMs is > 0.1 and < 2000.0)
                frameTimesMs.Add(dtMs);
        }

        return ComputeMetricsFromFrameTimesMs(bestName, frameTimesMs, durationSec);
    }

    /// <summary>Pure mathematical calculation of Average FPS, 1% Low FPS, Frame Time, and Stutter % from real frame durations.</summary>
    public static GamingBenchmarkSnapshot ComputeMetricsFromFrameTimesMs(string processName, IReadOnlyList<double> frameTimesMs, double durationSeconds)
    {
        if (frameTimesMs.Count < MinimumFramesForValidSample)
            return GamingBenchmarkSnapshot.Unavailable("Unavailable — insufficient real frame samples.");

        var sorted = frameTimesMs.OrderBy(x => x).ToArray();
        var avgMs = sorted.Average();
        var medianMs = sorted[sorted.Length / 2];
        var p99Idx = Math.Clamp((int)Math.Ceiling(sorted.Length * 0.99) - 1, 0, sorted.Length - 1);
        var p99Ms = sorted[p99Idx];

        var avgFps = avgMs > 0 ? 1000.0 / avgMs : 0;
        var onePercentLowFps = p99Ms > 0 ? 1000.0 / p99Ms : 0;
        var stutterThresholdMs = Math.Max(medianMs * 2.0, 25.0);
        var stutterFrames = sorted.Count(ms => ms > stutterThresholdMs);
        var stutterPct = (stutterFrames / (double)sorted.Length) * 100.0;

        return new GamingBenchmarkSnapshot(
            IsAvailable: true,
            ProcessName: processName,
            FrameCount: sorted.Length,
            DurationSeconds: Math.Round(durationSeconds, 1),
            AverageFps: Math.Round(avgFps, 1),
            OnePercentLowFps: Math.Round(onePercentLowFps, 1),
            AverageFrameTimeMs: Math.Round(avgMs, 2),
            P99FrameTimeMs: Math.Round(p99Ms, 2),
            StutterPercent: Math.Round(stutterPct, 2),
            CapturedAtUtc: DateTimeOffset.UtcNow,
            StatusNote: RuntimeText.T("gfx.measured", "Measured {0} real DXGI frames from {1} over {2}s.", sorted.Length, processName, durationSeconds.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)));
    }

    private void OnEventRecord(IntPtr eventRecordPtr)
    {
        if (!_running || eventRecordPtr == IntPtr.Zero) return;
        try
        {
            var header = Marshal.PtrToStructure<EVENT_HEADER>(eventRecordPtr);
            if (header.EventDescriptor.Id is not (DxgiPresentStartEventId or DxgiPresentMpoStartEventId)) return;
            var pid = header.ProcessId;
            if (pid == 0) return;
            _processNamesByPid.GetOrAdd(pid, static p => TryGetProcessName((int)p));
            var list = _timestampsByPid.GetOrAdd(pid, _ => []);
            lock (list)
            {
                if (list.Count < 120_000) // cap ~10 minutes at 200 FPS
                    list.Add(header.TimeStamp);
            }
        }
        catch { }
    }

    private void StopSessionInternal()
    {
        if (_sessionHandle == 0) return;
        const int nameChars = 256;
        var propsSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>() + (nameChars * 2);
        var propsPtr = Marshal.AllocHGlobal(propsSize);
        try
        {
            for (var i = 0; i < propsSize; i++) Marshal.WriteByte(propsPtr, i, 0);
            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER { BufferSize = (uint)propsSize },
                LoggerNameOffset = (uint)Marshal.SizeOf<EVENT_TRACE_PROPERTIES>(),
            };
            Marshal.StructureToPtr(props, propsPtr, false);
            _ = ControlTraceW(_sessionHandle, _sessionName, propsPtr, EventTraceControlStop);
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(propsPtr);
            _sessionHandle = 0;
        }
    }

    private static string TryGetProcessName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch { return ""; }
    }

    public void Dispose()
    {
        if (_running) _ = StopAndSummarize();
        else StopSessionInternal();
    }

    private const ulong InvalidTraceHandle = unchecked((ulong)-1);
    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint EventTraceControlStop = 1;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelInformation = 4;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeRawTimestamp = 0x00001000;
    private const uint ProcessTraceModeEventRecord = 0x10000000;

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void EventRecordCallback(IntPtr eventRecord);

    [StructLayout(LayoutKind.Sequential)]
    private struct WNODE_HEADER
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_DESCRIPTOR
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_HEADER
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EVENT_DESCRIPTOR EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct EVENT_TRACE_LOGFILEW
    {
        public string? LogFileName;
        public string? LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EVENT_TRACE CurrentEvent;
        public TRACE_LOGFILE_HEADER LogfileHeader;
        public IntPtr BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public IntPtr EventRecordCallback;
        public uint IsKernelTrace;
        public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_TRACE
    {
        public EVENT_TRACE_HEADER Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public IntPtr MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_TRACE_HEADER
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TRACE_LOGFILE_HEADER
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public IntPtr LoggerName;
        public IntPtr LogFileName;
        public TIME_ZONE_INFORMATION TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct TIME_ZONE_INFORMATION
    {
        public int Bias;
        public fixed char StandardName[32];
        public SYSTEMTIME StandardDate;
        public int StandardBias;
        public fixed char DaylightName[32];
        public SYSTEMTIME DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEMTIME
    {
        public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint StartTraceW(out ulong sessionHandle, string sessionName, IntPtr properties);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ControlTraceW(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern uint EnableTraceEx2(ulong traceHandle, ref Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, IntPtr enableParameters);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ulong OpenTraceW(ref EVENT_TRACE_LOGFILEW logfile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern uint ProcessTrace(ulong[] handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern uint CloseTrace(ulong traceHandle);
}
