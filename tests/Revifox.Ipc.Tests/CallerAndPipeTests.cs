using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

internal sealed class FakeSignature(bool ok) : ISignatureVerifier
{
    public int Calls;
    public bool IsSignedByUs(string imagePath) { Calls++; return ok; }
}

internal sealed class FakeIdentity(CallerIdentity? identity) : ICallerIdentityProvider
{
    public CallerIdentity? Identify(NamedPipeServerStream connected) => identity;
}

public class CallerPolicyTests
{
    private const string Me = "S-1-5-21-1-2-3-1001";
    private static readonly string Root = Path.Combine(Path.GetTempPath(), "RevifoxInstall");
    private static CallerIdentity Good() => new(42, Me, 2, Path.Combine(Root, "Revifox.App.exe"));
    private static CallerPolicy Policy(bool signed = true, FakeSignature? sig = null) => new(Me, 2, [Root], sig ?? new FakeSignature(signed));

    [Fact]
    public void The_right_user_session_location_and_signature_is_allowed() => Assert.Equal(CallerVerdict.Allowed, Policy().Check(Good()));

    [Fact]
    public void An_unknown_caller_is_refused()
    {
        Assert.Equal(CallerVerdict.UnknownCaller, Policy().Check(null));
        Assert.Equal(CallerVerdict.UnknownCaller, Policy().Check(Good() with { UserSid = "" }));
        Assert.Equal(CallerVerdict.UnknownCaller, Policy().Check(Good() with { ImagePath = "" }));
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-1002")]   // another user on the same PC
    [InlineData("S-1-1-0")]               // Everyone
    [InlineData("S-1-5-18")]              // SYSTEM
    [InlineData("S-1-5-7")]               // anonymous
    public void Another_user_is_refused_before_anything_else_is_checked(string sid)
    {
        var sig = new FakeSignature(true);
        Assert.Equal(CallerVerdict.WrongUser, Policy(sig: sig).Check(Good() with { UserSid = sid }));
        Assert.Equal(0, sig.Calls);
    }

    [Fact]
    public void The_same_user_in_another_session_is_refused()
    {
        Assert.Equal(CallerVerdict.WrongSession, Policy().Check(Good() with { SessionId = 3 }));
        Assert.Equal(CallerVerdict.WrongSession, Policy().Check(Good() with { SessionId = 0 }));
    }

    [Fact]
    public void An_image_outside_the_install_root_is_refused()
    {
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = @"C:\Users\someone\AppData\Local\Temp\Revifox.App.exe" }));
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = Root + "Evil" + Path.DirectorySeparatorChar + "x.exe" }));   // prefix trick
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = Path.Combine(Root, "..", "evil.exe") }));                      // traversal
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = @"\\server\share\Revifox.App.exe" }));
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = @"Revifox.App.exe" }));
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = "bad\0path" }));
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy().Check(Good() with { ImagePath = Root }));                                                      // the root itself is not a file in it
    }

    [Fact]
    public void An_unsigned_or_wrongly_signed_image_in_the_right_place_is_refused() =>
        Assert.Equal(CallerVerdict.BadSignature, Policy(signed: false).Check(Good()));

    [Fact]
    public void The_default_verifier_fails_closed() =>
        Assert.Equal(CallerVerdict.BadSignature, new CallerPolicy(Me, 2, [Root], new FailClosedSignatureVerifier()).Check(Good()));
}

/// <summary>Real named pipes, created in-process under a unique random name (ephemeral; nothing on the machine is configured).</summary>
public class PipeTests
{
    private static string NewName() => "revifox-test-" + Guid.NewGuid().ToString("N");
    private static SecurityIdentifier Me => WindowsIdentity.GetCurrent().User!;
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    [Fact]
    public void The_pipe_dacl_allows_only_the_launching_user_and_denies_network()
    {
        using var pipe = PipeSecurityFactory.CreateServer(NewName(), Me);
        var security = pipe.GetAccessControl();
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        var allow = rules.Where(r => r.AccessControlType == AccessControlType.Allow).ToList();
        var deny = rules.Where(r => r.AccessControlType == AccessControlType.Deny).ToList();
        var allowed = Assert.Single(allow);
        Assert.Equal(Me, allowed.IdentityReference);
        Assert.Equal(PipeAccessRights.ReadWrite, allowed.PipeAccessRights & PipeAccessRights.ReadWrite);
        Assert.False(allowed.PipeAccessRights.HasFlag(PipeAccessRights.CreateNewInstance));   // the user cannot create a second instance to intercept clients
        Assert.Equal(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), Assert.Single(deny).IdentityReference);

        var forbidden = new[]
        {
            WellKnownSidType.WorldSid, WellKnownSidType.AuthenticatedUserSid, WellKnownSidType.AnonymousSid, WellKnownSidType.BuiltinUsersSid,
            WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid, WellKnownSidType.InteractiveSid, WellKnownSidType.LocalSid,
        }.Select(t => new SecurityIdentifier(t, null)).ToList();
        Assert.DoesNotContain(allow, r => forbidden.Contains((SecurityIdentifier)r.IdentityReference));
        Assert.True(security.AreAccessRulesProtected);   // no inherited ACEs
    }

    [Fact]
    public void A_pipe_name_that_already_exists_cannot_be_adopted()
    {
        var name = NewName();
        using var first = PipeSecurityFactory.CreateServer(name, Me);
        var ex = Assert.ThrowsAny<Exception>(() => PipeSecurityFactory.CreateServer(name, Me).Dispose());   // FirstPipeInstance: squatting or racing fails loudly
        Assert.True(ex is IOException or UnauthorizedAccessException);
    }

    private static PipeServerOptions Options(string name, int session, string root) => new()
    {
        PipeName = name, LaunchingUserSid = Me.Value, LaunchingSessionId = session, AllowedImageRoots = [root],
        ServerIdleTimeout = TimeSpan.FromSeconds(30),
        Session = new SessionOptions { IdleTimeout = TimeSpan.FromSeconds(5), HandshakeTimeout = TimeSpan.FromSeconds(2), FrameTimeout = TimeSpan.FromSeconds(2) },
    };

    private static string Root => Path.GetDirectoryName(Environment.ProcessPath)!;
    private static int Session => Process.GetCurrentProcess().SessionId;

    private static NamedPipeClientStream Connect(string name)
    {
        var c = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        c.Connect((int)Wait.TotalMilliseconds);
        return c;
    }

    [Fact]
    public async Task The_real_pipe_serves_this_very_process_when_the_real_identity_lookup_agrees()
    {
        var name = NewName();
        var handler = new FakeHandler();
        var server = new NamedPipeIpcServer(Options(name, Session, Root), handler, new WindowsCallerIdentityProvider(), new FakeSignature(true));
        var run = Task.Run(() => server.RunAsync(CancellationToken.None));

        await using (var client = Connect(name))
        {
            using var session = await IpcClientSession.ConnectAsync(client, CancellationToken.None);
            var status = await session.GetStatusAsync(null, CancellationToken.None);
            Assert.True(status.DryRun);
            var apply = await session.ApplyBatchAsync(Harness.Batch("real-pipe"), CancellationToken.None);
            Assert.Equal("real-pipe", apply.BatchId);
        }
        Assert.Equal(ServerEnd.SessionEnded, await run.WaitAsync(Wait, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_real_identity_lookup_reports_this_process_truthfully()
    {
        // Observe what the OS says about an in-process client without any fake.
        var name = NewName();
        CallerIdentity? seen = null;
        var capture = new CaptureIdentity(new WindowsCallerIdentityProvider(), i => seen = i);
        var server = new NamedPipeIpcServer(Options(name, Session, Root), new FakeHandler(), capture, new FakeSignature(true));
        var run = Task.Run(() => server.RunAsync(CancellationToken.None));
        using (var client = Connect(name)) { await Task.Delay(300, TestContext.Current.CancellationToken); }
        Assert.Equal(ServerEnd.SessionEnded, await run.WaitAsync(Wait, TestContext.Current.CancellationToken));
        Assert.NotNull(seen);
        Assert.Equal((uint)Environment.ProcessId, seen!.ProcessId);
        Assert.Equal(Me.Value, seen.UserSid);
        Assert.Equal(Session, seen.SessionId);
        Assert.Equal(Path.GetFullPath(Environment.ProcessPath!), seen.ImagePath, ignoreCase: true);
    }

    private sealed class CaptureIdentity(ICallerIdentityProvider inner, Action<CallerIdentity?> seen) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connected) { var r = inner.Identify(connected); seen(r); return r; }
    }

    public static TheoryData<string, CallerVerdict> Refusals() => new()
    {
        { "user", CallerVerdict.WrongUser },
        { "session", CallerVerdict.WrongSession },
        { "path", CallerVerdict.UntrustedLocation },
        { "signature", CallerVerdict.BadSignature },
        { "unknown", CallerVerdict.UnknownCaller },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task A_refused_caller_is_disconnected_before_any_byte_is_exchanged_and_the_next_caller_is_served(string why, CallerVerdict expected)
    {
        var name = NewName();
        var good = new CallerIdentity(1, Me.Value, Session, Path.Combine(Root, "x.exe"));
        CallerIdentity? bad = why switch
        {
            "user" => good with { UserSid = "S-1-5-21-9-9-9-1234" },
            "session" => good with { SessionId = Session + 7 },
            "path" => good with { ImagePath = @"C:\Temp\evil\x.exe" },
            "unknown" => null,
            _ => good,
        };
        var calls = 0;
        var provider = new SequenceIdentity(() => calls++ == 0 ? bad : good);   // first connection is the bad one, second is genuine
        ISignatureVerifier signature = why == "signature" ? new SwitchingSignature() : new FakeSignature(true);
        var server = new NamedPipeIpcServer(Options(name, Session, Root), new FakeHandler(), provider, signature);
        var rejected = new List<CallerVerdict>();
        server.Rejected += rejected.Add;
        var run = Task.Run(() => server.RunAsync(CancellationToken.None));

        using (var intruder = Connect(name))
        {
            // the server hangs up without a challenge: the client reads EOF (or a broken pipe), never a frame
            var buffer = new byte[1];
            int n;
            try { n = await intruder.ReadAsync(buffer, TestContext.Current.CancellationToken).AsTask().WaitAsync(Wait, TestContext.Current.CancellationToken); } catch (IOException) { n = 0; }
            Assert.Equal(0, n);
        }

        await using (var client = Connect(name))
        {
            using var session = await IpcClientSession.ConnectAsync(client, CancellationToken.None);
            Assert.True((await session.GetStatusAsync(null, CancellationToken.None)).DryRun);
        }
        Assert.Equal(ServerEnd.SessionEnded, await run.WaitAsync(Wait, TestContext.Current.CancellationToken));
        Assert.Equal([expected], rejected);
    }

    private sealed class SequenceIdentity(Func<CallerIdentity?> next) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connected) => next();
    }

    /// <summary>Refuses the first image it is asked about, accepts later ones.</summary>
    private sealed class SwitchingSignature : ISignatureVerifier
    {
        private int _n;
        public bool IsSignedByUs(string imagePath) => _n++ > 0;
    }

    [Fact]
    public async Task An_engine_nobody_connects_to_exits_after_the_idle_timeout()
    {
        var o = Options(NewName(), Session, Root) with { ServerIdleTimeout = TimeSpan.FromMilliseconds(250) };
        var server = new NamedPipeIpcServer(o, new FakeHandler(), new WindowsCallerIdentityProvider(), new FakeSignature(true));
        Assert.Equal(ServerEnd.IdleTimeout, await server.RunAsync(CancellationToken.None).WaitAsync(Wait, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_server_can_be_stopped()
    {
        using var cts = new CancellationTokenSource();
        var server = new NamedPipeIpcServer(Options(NewName(), Session, Root), new FakeHandler(), new WindowsCallerIdentityProvider(), new FakeSignature(true));
        var run = server.RunAsync(cts.Token);
        await cts.CancelAsync();
        Assert.Equal(ServerEnd.Stopped, await run.WaitAsync(Wait, TestContext.Current.CancellationToken));
    }
}

public class LayeringTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }

    [Fact]
    public void The_ipc_assembly_references_no_engine_catalog_storage_or_ui_code()
    {
        var refs = typeof(IpcSession).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, r => r is "Revifox.Engine" or "Revifox.Catalog" or "Revifox.Storage" or "Revifox.Diagnostics" or "Revifox.Windows" or "Revifox.App" or "Revifox.Watcher");
    }

    [Fact]
    public void The_app_and_the_watcher_do_not_reference_the_ipc_server_code()
    {
        // The watcher references neither Ipc nor the engine. Since M5 the app references Ipc for its CLIENT side only (contracts, framing, client session):
        // no engine, and no source file of the app may use the server namespace (pipe server, session host, caller policy).
        var watcher = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Revifox.Watcher", "Revifox.Watcher.csproj"));
        Assert.DoesNotContain("Revifox.Ipc", watcher, StringComparison.Ordinal);
        Assert.DoesNotContain("Revifox.Engine", watcher, StringComparison.Ordinal);

        var app = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Revifox.App", "Revifox.App.csproj"));
        Assert.DoesNotContain("Revifox.Engine", app, StringComparison.Ordinal);
        Assert.DoesNotContain("Revifox.Catalog.csproj", app, StringComparison.Ordinal); // Revifox.CatalogView is the read-only display view
        var appDir = Path.Combine(RepoRoot(), "src", "Revifox.App");
        foreach (var file in Directory.EnumerateFiles(appDir, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\")))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("Revifox.Ipc.Server", text, StringComparison.Ordinal);
            Assert.DoesNotContain("using Revifox.Engine", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_client_namespace_depends_only_on_contracts_and_framing()
    {
        var client = typeof(IpcClientSession).Assembly.GetTypes().Where(t => t.Namespace == "Revifox.Ipc.Client").ToList();
        Assert.NotEmpty(client);
        foreach (var type in client)
        {
            var used = type.GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static)
                .Select(f => f.FieldType)
                .Concat(type.GetMethods(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly)
                    .SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)));
            Assert.DoesNotContain(used, t => t.Namespace == "Revifox.Ipc.Server");
        }
    }

    [Fact]
    public void There_is_no_command_line_entry_point()
    {
        // T18: the ipc assembly is a library; nothing in it can be launched non-interactively.
        Assert.Null(typeof(IpcSession).Assembly.EntryPoint);
        Assert.DoesNotContain(typeof(IpcSession).Assembly.GetTypes(), t => t.GetMethod("Main", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public) is not null);
    }
}
