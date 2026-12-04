using System.IO;
using System.Threading.Channels;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.App.Engine;

namespace Revifox.App.Tests.Engine;

/// <summary>One end of an in-memory duplex stream with real async reads and cancellation.</summary>
internal sealed class MemoryEnd : Stream
{
    private readonly Channel<byte[]> _in, _out;
    private byte[] _current = [];
    private int _pos;

    private MemoryEnd(Channel<byte[]> input, Channel<byte[]> output) { _in = input; _out = output; }

    public static (MemoryEnd Server, MemoryEnd Client) Pair()
    {
        var a = Channel.CreateUnbounded<byte[]>();
        var b = Channel.CreateUnbounded<byte[]>();
        return (new MemoryEnd(a, b), new MemoryEnd(b, a));
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        while (_pos >= _current.Length)
        {
            if (!await _in.Reader.WaitToReadAsync(ct).ConfigureAwait(false)) return 0;
            if (_in.Reader.TryRead(out var next)) { _current = next; _pos = 0; }
        }
        var n = Math.Min(buffer.Length, _current.Length - _pos);
        _current.AsMemory(_pos, n).CopyTo(buffer);
        _pos += n;
        return n;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        if (!_out.Writer.TryWrite(buffer.ToArray())) throw new IOException("closed");
        return ValueTask.CompletedTask;
    }

    protected override void Dispose(bool disposing) { if (disposing) _out.Writer.TryComplete(); base.Dispose(disposing); }
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Flush() { }
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

internal sealed class TempDir : IEngineDataDirectory, IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "revifox-app-engine-" + Guid.NewGuid().ToString("N"));

    public string GetFilePath(string fileName)
    {
        Directory.CreateDirectory(Root);
        return Path.Combine(Root, fileName);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

/// <summary>
/// The fake engine host of the M5 plan: the engine's REAL request handler (validation, catalog lint, preflight, journal, executor) over the in-memory
/// fake adapter, served through the REAL session protocol over an in-memory duplex stream. Nothing real is touched.
/// </summary>
internal sealed class FakeEngineHost : IDisposable
{
    private const string Fv = "11-26H2";
    private readonly TempDir _dir = new();
    private readonly ChangeJournal _journal;
    private readonly CancellationTokenSource _stop = new();

    public FakeSystemAdapter World { get; }
    public RequestHandler Handler { get; }
    public int Connections { get; private set; }

    /// <summary>The kind of every request the engine received over the wire, in order ("GetStatus", "PlanBatch", "ApplyBatch", "UndoChange", "Cancel", "PlanSafeFixes").</summary>
    public List<string> Requests { get; } = [];

    private sealed class Recording(RequestHandler inner, List<string> log) : IRequestHandler
    {
        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) { lock (log) log.Add("ApplyBatch"); return inner.ApplyBatch(body, ct); }
        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) { lock (log) log.Add("UndoChange"); return inner.UndoChange(body, ct); }
        public StatusReply GetStatus(GetStatusBody body) { lock (log) log.Add("GetStatus"); return inner.GetStatus(body); }
        public CancelReply Cancel(CancelBody body) { lock (log) log.Add("Cancel"); return inner.Cancel(body); }
        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) { lock (log) log.Add("PlanSafeFixes"); return inner.PlanSafeFixes(body, ct); }
        public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct) { lock (log) log.Add("PlanBatch"); return inner.PlanBatch(body, ct); }
        public RevertAllReply PlanRevertAll(RevertAllBody body, CancellationToken ct) { lock (log) log.Add("PlanRevertAll"); return inner.PlanRevertAll(body, ct); }
        public RevertAllReply RevertAll(RevertAllBody body, CancellationToken ct) { lock (log) log.Add("RevertAll"); return inner.RevertAll(body, ct); }
        public UndoChangeReply KeepCurrent(KeepCurrentBody body, CancellationToken ct) { lock (log) log.Add("KeepCurrent"); return inner.KeepCurrent(body, ct); }
    }

    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    public const string StartupEntry = "turn-off-foo-sync-startup", RemoveEntry = "remove-foo-old-tool", SafeStartupEntry = "safe-turn-off-foo-helper", ServiceEntry = "turn-off-foo-service", GpuEntry = "turn-on-gpu-scheduling";

    private static Compatibility Compat() => new() { FeatureVersions = [Fv], Editions = [WindowsEdition.Home, WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] };

    private static CatalogEntry Entry(string id, string title, Reversibility reversibility, IReadOnlyList<Operation> apply, IReadOnlyList<Operation>? undo, ValidationStatus status = ValidationStatus.FakeTested, Tier tier = Tier.NeedsOk, OemRole oemRole = OemRole.None) => new()
    {
        Id = id,
        Title = title,
        Explanation = "A test entry that only exists in the fake engine.",
        Tier = tier,
        Reversibility = reversibility,
        TargetPublisher = TargetPublisher.ThirdParty,
        OemRole = oemRole,
        Compatibility = Compat(),
        DependencyChecks = [],
        TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26300 }],
        Validation = [new ValidationRecord { FeatureVersion = Fv, Status = status, Editions = [WindowsEdition.Home, WindowsEdition.Pro] }],
        Operations = [.. apply, .. undo ?? []],
        Detect = apply,
        Apply = apply,
        Verify = apply,
        Undo = undo,
    };

    /// <param name="validated">Marks the entries DevPcValidated so the REAL handler will run them for real against the FAKE adapter (only to seed a journal with rows).</param>
    public FakeEngineHost(bool dryRun = true, bool validated = false, bool? explicitOptIn = null, ManagedPcState managedState = ManagedPcState.Unmanaged, string featureVersion = Fv)
    {
        _journal = ChangeJournal.Open(_dir);
        World = new FakeSystemAdapter()
            .SeedStartup("foo-sync", EnabledState.Enabled)
            .SeedStartup("foo-helper", EnabledState.Enabled)
            .SeedStartup("pol-helper", EnabledState.Enabled)
            .MarkPolicyControlled(OperationKind.DisableStartupEntry, "pol-helper")
            .SeedStartup("ms-helper", EnabledState.Enabled)
            .MarkMicrosoft(OperationKind.DisableStartupEntry, "ms-helper")
            .SeedPackage("Contoso.OldTool_1a2b")
            .SeedService("foo-svc", ServiceStartType.Manual)
            .SeedRegistry("graphics.hardware-gpu-scheduling", 1);
        Operation[] gpuOn = [new SetRegistryValue { Setting = new EngineTargetId("graphics.hardware-gpu-scheduling"), Value = 2 }];
        Operation[] gpuOff = [new SetRegistryValue { Setting = new EngineTargetId("graphics.hardware-gpu-scheduling"), Value = 1 }];
        Operation[] off = [new DisableStartupEntry { Entry = new EngineTargetId("foo-sync"), State = EnabledState.Disabled }];
        Operation[] on = [new DisableStartupEntry { Entry = new EngineTargetId("foo-sync"), State = EnabledState.Enabled }];
        Operation[] safeOff = [new DisableStartupEntry { Entry = new EngineTargetId("foo-helper"), State = EnabledState.Disabled }];
        Operation[] safeOn = [new DisableStartupEntry { Entry = new EngineTargetId("foo-helper"), State = EnabledState.Enabled }];
        Operation[] polOff = [new DisableStartupEntry { Entry = new EngineTargetId("pol-helper"), State = EnabledState.Disabled }];
        Operation[] polOn = [new DisableStartupEntry { Entry = new EngineTargetId("pol-helper"), State = EnabledState.Enabled }];
        Operation[] msOff = [new DisableStartupEntry { Entry = new EngineTargetId("ms-helper"), State = EnabledState.Disabled }];
        Operation[] msOn = [new DisableStartupEntry { Entry = new EngineTargetId("ms-helper"), State = EnabledState.Enabled }];
        Operation[] remove = [new RemoveAppPackage { Package = new EngineTargetId("Contoso.OldTool_1a2b") }];
        Operation[] svcOff = [new SetServiceStartType { Service = new EngineTargetId("foo-svc"), StartType = ServiceStartType.Disabled }];
        Operation[] svcOn = [new SetServiceStartType { Service = new EngineTargetId("foo-svc"), StartType = ServiceStartType.Manual }];
        var entryStatus = validated ? ValidationStatus.DevPcValidated : ValidationStatus.FakeTested;
        var catalog = new InMemoryEngineCatalog([
            Entry(StartupEntry, "Turn off Foo Sync at startup", Reversibility.Reversible, off, on, entryStatus, Tier.NeedsOk),
            Entry(SafeStartupEntry, "Turn off Foo Helper at startup", Reversibility.Reversible, safeOff, safeOn, entryStatus, Tier.Safe),
            Entry("safe-policy-helper", "Policy controlled helper", Reversibility.Reversible, polOff, polOn, entryStatus, Tier.Safe),
            Entry("safe-ms-helper", "Forged Microsoft helper", Reversibility.Reversible, msOff, msOn, entryStatus, Tier.Safe),
            Entry("safe-unknown-oem", "Unknown OEM helper", Reversibility.Reversible, safeOff, safeOn, entryStatus, Tier.Safe, OemRole.UnknownOem),
            Entry(RemoveEntry, "Remove Foo Old Tool", Reversibility.NotReversible, remove, null),
            Entry(ServiceEntry, "Turn off the Foo service", Reversibility.Reversible, svcOff, svcOn, entryStatus),
            Entry(GpuEntry, "Turn on GPU scheduling", Reversibility.Reversible, gpuOn, gpuOff, entryStatus),
        ]);
        var settings = new EngineIpcSettings
        {
            FeatureVersion = featureVersion,
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(managedState, [])),
            DryRun = dryRun,
            ExplicitOptIn = explicitOptIn ?? !dryRun,
        };
        Handler = new RequestHandler(_journal, World, World, new Preflight(new Space(), new Battery()), catalog, settings);
    }

    /// <summary>A client whose every connection is a fresh in-memory session served by the real protocol.</summary>
    public IpcEngineClient NewClient() => new(Connect);

    public Task<Stream> Connect(CancellationToken ct)
    {
        Connections++;
        var (server, client) = MemoryEnd.Pair();
        _ = IpcSession.RunAsync(server, new Recording(Handler, Requests), null, _stop.Token);
        return Task.FromResult<Stream>(client);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _journal.Dispose();
        _dir.Dispose();
    }
}
