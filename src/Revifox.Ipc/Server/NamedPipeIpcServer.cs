using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Revifox.Ipc.Server;

/// <summary>
/// The pipe's security descriptor. Why an explicit DACL and not only <c>PipeOptions.CurrentUserOnly</c>: CurrentUserOnly grants the
/// token user of the CREATING process. The engine runs elevated, and with "over the shoulder" UAC that is a different (admin) account
/// than the interactive user, so CurrentUserOnly would lock the real UI out, while "fixing" that by widening it (Everyone, Authenticated
/// Users, Users) would let any local process or account talk to an elevated engine. It also says nothing about the Windows session.
/// So the DACL is built from the launching user's SID, which the host learned from how the UI started it:
/// <list type="number">
/// <item>DENY the network logon SID everything: this is the control that keeps remote (network-logon) clients out. The managed
/// pipe API does not expose PIPE_REJECT_REMOTE_CLIENTS and that flag was not verified here, so no claim is made about it, and a remote client
/// cannot be tested on a single PC. A remote caller would also fail the SID and process-identity checks in <see cref="CallerPolicy"/>;</item>
/// <item>ALLOW the launching user's SID read/write ONLY. No Everyone, Authenticated Users, Users, Administrators, SYSTEM or anonymous ACE.</item>
/// </list>
/// The creating process needs no ACE: its handle already has the access it asked for. Because the user holds no CreateNewInstance right,
/// the same user's other processes cannot create a second instance of the pipe to intercept clients; the server also creates exactly one
/// instance (MaxNumberOfServerInstances = 1, reused after Disconnect, so the name is never unowned) with FirstPipeInstance on (a pre-existing
/// pipe of that name makes creation fail instead of being adopted). The same-session rule is enforced per connection by <see cref="CallerPolicy"/>
/// (a DACL cannot express it), so a user logged on twice is held to the session the UI was launched in.
/// </summary>
[SupportedOSPlatform("windows")]
public static class PipeSecurityFactory
{
    public static PipeSecurity Create(SecurityIdentifier launchingUser)
    {
        ArgumentNullException.ThrowIfNull(launchingUser);
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(launchingUser, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return security;
    }

    /// <summary>Creates the single, first instance of the pipe with the locked-down DACL.</summary>
    public static NamedPipeServerStream CreateServer(string pipeName, SecurityIdentifier launchingUser) =>
        NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, Create(launchingUser));
}

public sealed record PipeServerOptions
{
    public required string PipeName { get; init; }

    /// <summary>The launching user's SID in string form; the engine host learns it from how the UI started it.</summary>
    public required string LaunchingUserSid { get; init; }

    /// <summary>Windows session of the launching UI.</summary>
    public required int LaunchingSessionId { get; init; }

    /// <summary>Install roots a caller's image must live under (ordinary users cannot write there).</summary>
    public required IReadOnlyList<string> AllowedImageRoots { get; init; }

    /// <summary>The engine exits when no client connects for this long.</summary>
    public TimeSpan ServerIdleTimeout { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>The engine is per UI session: it exits when the connected UI goes away.</summary>
    public bool ExitWhenSessionEnds { get; init; } = true;

    /// <summary>
    /// Maximum consecutive refused connections before the server exits to bound same-user pipe-flood DoS
    /// (threat model residual (c)). Zero disables the cap.
    /// </summary>
    public int MaxConsecutiveRejections { get; init; } = 32;

    public SessionOptions Session { get; init; } = new();

    /// <summary>admits the exact release client when it runs from a portable folder outside <see cref="AllowedImageRoots"/>. Null: never.</summary>
    public IPortableClientVerifier? PortableClients { get; init; }
}

public enum ServerEnd { SessionEnded, IdleTimeout, Stopped, TooManyRejections }

/// <summary>
/// Serves one pipe, one connection at a time. A connection is refused (disconnected before a single byte is exchanged) unless
/// <see cref="CallerPolicy"/> allows the OS-reported identity; <see cref="Rejected"/> is called with the verdict so the host can log it.
/// There is no way to start this from a command line: it is a library type the interactive host creates after UAC.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NamedPipeIpcServer(PipeServerOptions options, IRequestHandler handler, ICallerIdentityProvider identities, ISignatureVerifier signature)
{
    public event Action<CallerVerdict>? Rejected;
    public event Action<SessionEnd>? SessionEnded;

    public async Task<ServerEnd> RunAsync(CancellationToken ct)
    {
        var policy = new CallerPolicy(options.LaunchingUserSid, options.LaunchingSessionId, options.AllowedImageRoots, signature, portableClients: options.PortableClients);
        using var pipe = PipeSecurityFactory.CreateServer(options.PipeName, new SecurityIdentifier(options.LaunchingUserSid));
        var consecutiveRejections = 0;
        while (!ct.IsCancellationRequested)
        {
            using (var wait = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                wait.CancelAfter(options.ServerIdleTimeout);
                try { await pipe.WaitForConnectionAsync(wait.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return ct.IsCancellationRequested ? ServerEnd.Stopped : ServerEnd.IdleTimeout; }
            }

            var caller = identities.Identify(pipe);
            var verdict = policy.Check(caller);
            if (verdict != CallerVerdict.Allowed)
            {
                Rejected?.Invoke(verdict);
                Reconnect(pipe);
                consecutiveRejections++;
                if (options.MaxConsecutiveRejections > 0 && consecutiveRejections >= options.MaxConsecutiveRejections)
                    return ServerEnd.TooManyRejections;
                continue;
            }

            consecutiveRejections = 0;
            var end = await IpcSession.RunAsync(pipe, handler, options.Session, ct, caller).ConfigureAwait(false);
            SessionEnded?.Invoke(end);
            if (options.ExitWhenSessionEnds) return ServerEnd.SessionEnded;
            Reconnect(pipe);
        }
        return ServerEnd.Stopped;
    }

    private static void Reconnect(NamedPipeServerStream pipe)
    {
        try { pipe.Disconnect(); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException) { /* already gone */ }
    }
}
