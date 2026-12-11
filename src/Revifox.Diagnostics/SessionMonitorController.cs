using Revifox.Core;

namespace Revifox.Diagnostics;

/// <summary>Configuration for <see cref="SessionMonitorController"/>.</summary>
public sealed record SessionMonitorOptions
{
    /// <summary>Optional session monitor MUST default OFF (zero background work and zero disk writes until explicitly started).</summary>
    public bool EnabledByDefault { get; init; } = false;
    public TimeSpan AcInterval { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan BatteryInterval { get; init; } = TimeSpan.FromSeconds(5);
    public bool SuspendWhenMinimized { get; init; } = true;
    public bool SuspendDuringBenchmark { get; init; } = true;
}

/// <summary>
/// optional session-scoped live monitor controller.
/// Defaults OFF, adapts cadence between AC (~1 Hz) and battery (slower), suspends automatically when minimized
/// or during benchmarks, writes zero periodic disk state, and guarantees zero orphan background work on stop/exit.
/// </summary>
public sealed class SessionMonitorController : IAsyncDisposable
{
    private readonly Func<CancellationToken, Task> _sampleAction;
    private readonly Func<bool?> _isOnAcPower;
    private readonly SessionMonitorOptions _options;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _sampling = new(1, 1);

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private volatile bool _minimized;
    private volatile bool _benchmarkActive;
    private int _activeWorkers;
    private int _samplesCompleted;
    private int _suspendedTicks;

    public SessionMonitorController(
        Func<CancellationToken, Task> sampleAction,
        Func<bool?> isOnAcPower,
        SessionMonitorOptions? options = null)
    {
        _sampleAction = sampleAction ?? throw new ArgumentNullException(nameof(sampleAction));
        _isOnAcPower = isOnAcPower ?? throw new ArgumentNullException(nameof(isOnAcPower));
        _options = options ?? new SessionMonitorOptions();
    }

    public bool IsRunning { get { lock (_gate) return _loopTask is { IsCompleted: false }; } }
    public bool IsSuspended => (_options.SuspendWhenMinimized && _minimized) || (_options.SuspendDuringBenchmark && _benchmarkActive);
    public int ActiveWorkers => Volatile.Read(ref _activeWorkers);
    public int SamplesCompleted => Volatile.Read(ref _samplesCompleted);
    public int SuspendedTicks => Volatile.Read(ref _suspendedTicks);

    /// <summary>Effective polling interval given current AC/battery power state.</summary>
    public TimeSpan CurrentInterval => _isOnAcPower() == true ? _options.AcInterval : _options.BatteryInterval;

    public void SetMinimized(bool minimized) => _minimized = minimized;
    public void SetBenchmarkActive(bool benchmarkActive) => _benchmarkActive = benchmarkActive;

    public async Task DrainSampleAsync(CancellationToken ct)
    {
        await _sampling.WaitAsync(ct).ConfigureAwait(false);
        _sampling.Release();
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_loopTask is { IsCompleted: false }) return;
            _cts?.Dispose();
            _cts = new CancellationTokenSource();
            var ct = _cts.Token;
            _loopTask = Task.Run(() => RunLoopAsync(ct), CancellationToken.None);
        }
    }

    public async Task StopAsync()
    {
        Task? loop;
        CancellationTokenSource? cts;
        lock (_gate)
        {
            loop = _loopTask;
            cts = _cts;
            _loopTask = null;
            _cts = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        try
        {
            if (loop is not null) await loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        finally { cts?.Dispose(); }
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        Interlocked.Increment(ref _activeWorkers);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await _sampling.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (IsSuspended) Interlocked.Increment(ref _suspendedTicks);
                    else
                    {
                        await _sampleAction(ct).ConfigureAwait(false);
                        Interlocked.Increment(ref _samplesCompleted);
                    }
                }
                finally { _sampling.Release(); }

                var delay = CurrentInterval;
                if (delay < TimeSpan.FromMilliseconds(10)) delay = TimeSpan.FromMilliseconds(10);
                await Task.Delay(delay, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Clean exit.
        }
        finally
        {
            Interlocked.Decrement(ref _activeWorkers);
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync());
}
