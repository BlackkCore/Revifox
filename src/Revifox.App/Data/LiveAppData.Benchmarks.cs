using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.Windows.Security;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    internal SessionMonitorController? ActiveSessionMonitor { get; set; }
    internal Func<bool?> ReadBenchmarkAcPower { get; init; } = () => PowerStateReader.Read().Data?.OnAc;
    internal Func<CancellationToken, double?> ReadSessionCpu { get; init; } = ReadCpu;
    private readonly SemaphoreSlim _benchmarkGate = new(1, 1);
    private readonly object _monitorGate = new();
    private bool _benchmarkRunning, _monitorMinimized;

    internal void SetMonitorMinimized(bool minimized)
    {
        lock (_monitorGate)
        {
            _monitorMinimized = minimized;
            ActiveSessionMonitor?.SetMinimized(minimized);
        }
    }

    internal async Task RunSessionMonitorAsync(IProgress<double?> progress, CancellationToken ct)
    {
        await using var monitor = new SessionMonitorController(token =>
        {
            var value = ReadSessionCpu(token);
            progress.Report(value is { } cpu && double.IsFinite(cpu) && cpu is >= 0 and <= 100 ? cpu : null);
            return Task.CompletedTask;
        }, ReadBenchmarkAcPower);
        lock (_monitorGate)
        {
            if (ActiveSessionMonitor is not null) throw new InvalidOperationException("The session monitor is already running.");
            monitor.SetBenchmarkActive(_benchmarkRunning);
            monitor.SetMinimized(_monitorMinimized);
            ActiveSessionMonitor = monitor;
            monitor.Start();
        }
        try { await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false); }
        finally
        {
            try { await monitor.StopAsync().ConfigureAwait(false); }
            finally { lock (_monitorGate) ActiveSessionMonitor = null; }
        }
    }

    private static double? ReadCpu(CancellationToken ct)
    {
        var sample = new PdhCounterReader().Sample([@"\Processor(_Total)\% Processor Time"], 1, 100, ct);
        return sample.Data?.FirstOrDefault(s => s.Status == SourceStatus.Ok)?.Values.FirstOrDefault();
    }

    /// <summary>
    /// Runs a user-controlled local benchmark while automatically suspending
    /// any active <see cref="SessionMonitorController"/> for the duration of the run, resuming it cleanly
    /// in a finally block, and persisting completed/canonical evidence into <see cref="MeasurementStore"/>.
    /// </summary>
    public async Task<BenchmarkRunResult> RunLocalBenchmarkAsync(
        BenchmarkDomain domain,
        Func<CancellationToken, ValueTask<BenchmarkRunResult>> workload,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(workload);

        if (!_benchmarkGate.Wait(0, ct))
            throw new InvalidOperationException("Another benchmark is running.");

        SessionMonitorController? monitor;
        lock (_monitorGate)
        {
            _benchmarkRunning = true;
            monitor = ActiveSessionMonitor;
            monitor?.SetBenchmarkActive(true);
        }
        try
        {
            if (monitor is not null) await monitor.DrainSampleAsync(ct).ConfigureAwait(false);
            progress?.Report($"Starting {domain} benchmark...");
            var before = await Task.Run(ReadBenchmarkRunContext, ct).ConfigureAwait(false);
            var result = await workload(ct).ConfigureAwait(false);
            var completedAt = _clock.GetUtcNow();
            var after = await Task.Run(ReadBenchmarkRunContext).ConfigureAwait(false);
            result = result with
            {
                Context = before is not null && before == after
                    ? before with { DeviceFingerprint = result.Context?.DeviceFingerprint }
                    : null,
                CompletedAtUtc = completedAt,
            };
            using var store = MeasurementStore.Open(_userStatePath);
            BenchmarkRunner.PersistResult(store, result);
            progress?.Report($"{domain} benchmark finished: {result.Status}");
            return result;
        }
        finally
        {
            lock (_monitorGate)
            {
                _benchmarkRunning = false;
                ActiveSessionMonitor?.SetBenchmarkActive(false);
            }
            _benchmarkGate.Release();
        }
    }

    public Task<BenchmarkRunResult> RunComputeBenchmarkAsync(
        int workIterations = 256,
        int sampleCount = 5,
        bool? isOnAcPower = null,
        BenchmarkEnvironmentGuard? environment = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        RunLocalBenchmarkAsync(
            BenchmarkDomain.Compute,
            token => new ValueTask<BenchmarkRunResult>(Task.Run(() =>
            {
                var ac = isOnAcPower ?? ReadBenchmarkAcPower();
                var observed = environment ?? (ac == true ? new BenchmarkEnvironmentGuard(BackgroundCpuPercent: ReadSessionCpu(token)) : null);
                return BenchmarkRunner.RunCompute(workIterations, sampleCount, ac, clock: _clock,
                    cancellationToken: token, environment: observed);
            })),
            progress,
            ct);

    public Task<BenchmarkRunResult> RunMemoryBenchmarkAsync(
        int bufferBytes = 8 * 1024 * 1024,
        int passesPerSample = 4,
        int sampleCount = 5,
        bool? isOnAcPower = null,
        BenchmarkEnvironmentGuard? environment = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        RunLocalBenchmarkAsync(
            BenchmarkDomain.Memory,
            token => new ValueTask<BenchmarkRunResult>(Task.Run(() => BenchmarkRunner.RunMemory(bufferBytes, passesPerSample, sampleCount,
                isOnAcPower: isOnAcPower ?? ReadBenchmarkAcPower(), clock: _clock, cancellationToken: token, environment: environment))),
            progress,
            ct);

    public Task<BenchmarkRunResult> RunResponsivenessBenchmarkAsync(
        Func<CancellationToken, ValueTask> renderedActionCallback,
        int sampleCount = 7,
        BenchmarkEnvironmentGuard? environment = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        RunLocalBenchmarkAsync(
            BenchmarkDomain.Responsiveness,
            token => new ValueTask<BenchmarkRunResult>(BenchmarkRunner.RunResponsivenessAsync(renderedActionCallback, sampleCount, clock: _clock, cancellationToken: token, environment: environment)),
            progress,
            ct);

    internal Task<BenchmarkRunResult> RunWpfRenderBenchmarkAsync(Dispatcher dispatcher, CancellationToken ct) =>
        RunLocalBenchmarkAsync(BenchmarkDomain.Responsiveness,
            token => new ValueTask<BenchmarkRunResult>(BenchmarkRunner.RunResponsivenessAsync(
                async renderToken => await dispatcher.InvokeAsync(VerifyRenderedBitmap, DispatcherPriority.Background, renderToken).Task.ConfigureAwait(false),
                clock: _clock, cancellationToken: token, environment: new(RenderedCompletionVerified: true),
                renderedWorkloadVersion: "meas-01b-u/1.2.0", cacheMode: "wpf-offscreen-bitmap")),
            ct: ct);

    internal static void VerifyRenderedBitmap()
    {
        var visual = new DrawingVisual();
        using (var drawing = visual.RenderOpen())
            drawing.DrawRectangle(Brushes.CornflowerBlue, null, new Rect(0, 0, 256, 256));
        var bitmap = new RenderTargetBitmap(256, 256, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var pixels = new byte[8];
        bitmap.CopyPixels(new Int32Rect(127, 128, 2, 1), pixels, pixels.Length, 0);
        if (!pixels.AsSpan().SequenceEqual(new byte[] { 237, 149, 100, 255, 237, 149, 100, 255 }))
            throw new InvalidOperationException("The WPF benchmark bitmap failed its pixel verification.");
    }

    internal Task<BenchmarkRunResult> RunStorageBenchmarkAsync(CancellationToken ct) =>
        RunLocalBenchmarkAsync(BenchmarkDomain.Storage,
            token => new ValueTask<BenchmarkRunResult>(Task.Run(() => RunSystemVolumeBenchmark(token), token)), ct: ct);

    private BenchmarkRunResult RunSystemVolumeBenchmark(CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        var hardware = Hardware().Read();
        var matches = hardware.Drives.Where(d => d.Id == hardware.SystemDiskId).Take(2).ToArray();
        if (hardware.DriveStatus != SourceStatus.Ok || matches is not [var disk]
            || disk.DeviceReportedHealthy != true || disk.ReadErrorsTotal is > 0
            || disk.WearPercentUsed is >= 90 || disk.SizeBytes <= 0)
            return BenchmarkRunner.StorageUnavailable(now, "Skipped: the system disk is degraded or its health is unknown.");

        try
        {
            var directory = Path.GetDirectoryName(Path.GetFullPath(_userStatePath))!;
            var root = Path.GetPathRoot(directory)!;
            var drive = new DriveInfo(root);
            if (!string.Equals(root, Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase)
                || drive.DriveType != DriveType.Fixed || drive.AvailableFreeSpace < new BenchmarkSafetyLimits().MinFreeStorageBytes
                || !DirectoryAclGuard.VerifyNoReparsePointsInPath(directory).IsCompliant)
                return BenchmarkRunner.StorageUnavailable(now, "Skipped: the dataset requires a local system volume with sufficient free space.");
            var path = Path.Combine(directory, "revifox-storage-v1.dat");
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(path).IsCompliant)
                return BenchmarkRunner.StorageUnavailable(now, "Skipped: the dataset path contains a reparse point.");
            var bytes = new byte[8 * 1024 * 1024];
            uint state = 0x9e3779b9;
            for (var i = 0; i < bytes.Length; i++)
            {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                bytes[i] = (byte)state;
            }
            ct.ThrowIfCancellationRequested();
            if (!File.Exists(path))
            {
                Directory.CreateDirectory(directory);
                var pending = Path.Combine(directory, "revifox-storage-v1-" + Guid.NewGuid().ToString("N") + ".pending");
                try
                {
                    using (var created = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        created.Write(bytes);
                        created.Flush(flushToDisk: true);
                    }
                    File.Move(pending, path);
                }
                finally { File.Delete(pending); }
            }
            using var dataset = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1, FileOptions.SequentialScan);
            if (!PreMainActivationGuard.TryGetFileIdentity(dataset.SafeFileHandle, out var identity, out _)
                || !identity.HasSingleHardLink || identity.IsReparsePoint || identity.FileSize != bytes.Length
                || !PreMainActivationGuard.TryInspectFileIdentity(Path.Combine(Environment.SystemDirectory, "kernel32.dll"), out var systemFile, out _)
                || identity.VolumeSerialNumber != systemFile.VolumeSerialNumber)
                return BenchmarkRunner.StorageUnavailable(now, "Skipped: the fixed dataset file identity could not be verified.");
            var result = BenchmarkRunner.RunStorageRead(dataset, cacheMode: "warm-os-sequential-read-only", clock: _clock,
                cancellationToken: ct, expectedChecksum: Convert.ToHexStringLower(SHA256.HashData(bytes)), warmCache: true);
            var fingerprint = Hash(FormattableString.Invariant($"{identity.VolumeSerialNumber:X8}|{disk.Id}|{disk.Media}|{disk.Bus}|{disk.SizeBytes}"));
            var context = ReadBenchmarkRunContext();
            return result with { Context = context is null ? null : context with { DeviceFingerprint = fingerprint } };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return BenchmarkRunner.StorageUnavailable(now, "Skipped: the system-volume dataset was unavailable.");
        }
    }

    private BenchmarkRunContext? ReadBenchmarkRunContext()
    {
        var policy = WindowsPolicySecurityReader.Read(_registry, uptimeSeconds: _uptimeSeconds, clock: _clock);
        var ac = ReadBenchmarkAcPower();
        var session = _sessionIdentity.Read();
        var memory = PhysicalMemoryReader.ReadTotalBytes();
        var cpu = _registry.ReadString(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString");
        var scheme = _registry.ReadString(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes", "ActivePowerScheme");
        if (policy.Os is not { Build: > 0 } os || policy.PendingReboot.AnySignalUnknownOrDenied || ac is null
            || session is not { Status: SourceStatus.Ok, UserSid: { }, LogonSessionId: { } login }
            || memory.Status != SourceStatus.Ok || cpu.Status != SourceStatus.Ok || scheme.Status != SourceStatus.Ok
            || !Guid.TryParse(scheme.Data, out var powerScheme))
            return null;

        return new BenchmarkRunContext(new ExperimentEnvironmentV1
        {
            OsBuild = os.Build,
            Edition = os.Edition,
            Architecture = os.Architecture,
            BootType = "session",
            PowerSource = ac.Value ? "ac" : "battery",
            UserSidHash = Hash(session.UserSid),
            ServicingPending = policy.PendingReboot.AnyRebootPending,
        }, Hash(FormattableString.Invariant($"{os.Build}.{os.Ubr}|{cpu.Data}|{Environment.ProcessorCount}|{memory.Data}|{powerScheme}|{login}|{session.LogonTimeUtc:O}")));
    }

    private static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal IReadOnlyList<BenchmarkRunResult> LoadBenchmarkHistory()
    {
        using var store = OpenReadOrNull(_userStatePath);
        return store is null ? [] : BenchmarkRunner.ReadHistory(store, _clock.GetUtcNow());
    }

    internal IReadOnlyList<CrossDomainOutcomeReport> LoadPostUndoBenchmarks(IReadOnlyList<BenchmarkRunResult> history)
    {
        var changes = AppliedChanges.Read().Where(c => c.IsRealCommit).ToArray();
        var change = changes.Where(c => c.RevertedAtUtc.HasValue).MaxBy(c => c.RevertedAtUtc);
        if (change?.RevertedAtUtc is not { } undone || changes.Any(c => c != change
            && (c.AppliedAtUtc >= change.AppliedAtUtc || c.RevertedAtUtc >= change.AppliedAtUtc)))
            return [];

        var now = _clock.GetUtcNow();
        var eligible = history.Where(r => r.ObservedAtUtc > change.AppliedAtUtc
            && r.Context?.Environment.ServicingPending == false
            && r.CompletedAtUtc is { } end && end >= r.ObservedAtUtc && end <= now
            && (end < undone || r.ObservedAtUtc > undone)).ToArray();
        return eligible.GroupBy(r => r.Domain)
            .Select(g => (Runs: g, Reference: g.Where(r => r.Status == BenchmarkRunStatus.Completed && r.ObservedAtUtc > undone).MaxBy(r => r.ObservedAtUtc)))
            .Where(s => s.Reference?.Context is not null)
            .Select(s => CrossDomainOutcomeEvaluator.EvaluatePostUndoOutcome(change, s.Runs.Key,
                s.Runs.ToArray(), s.Reference!.Context!.Environment, now))
            .ToArray();
    }

    /// <summary>Evaluates cross-domain before/after benchmark outcomes through the unified OutcomeV1 contract.</summary>
    public CrossDomainOutcomeReport EvaluateCrossDomainOutcome(
        AppliedChange change,
        BenchmarkDomain domain,
        IReadOnlyList<BenchmarkRunResult> runs,
        ExperimentEnvironmentV1 environment,
        IReadOnlyList<AppliedChange>? allChanges = null,
        IReadOnlyList<string>? adverseSignals = null) =>
        CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(
            change, domain, runs, environment, _clock.GetUtcNow(), allChanges, adverseSignals);
}
