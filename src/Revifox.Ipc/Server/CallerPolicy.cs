using System.IO.Pipes;

namespace Revifox.Ipc.Server;

/// <summary>
/// Who is on the other end of the pipe, as the OS (not the message) says.
/// Includes process creation time, logon authentication ID, elevation state, and remote-client status.
/// </summary>
public sealed record CallerIdentity(
    uint ProcessId,
    string UserSid,
    int SessionId,
    string ImagePath,
    long ProcessCreationTimeUtcFileTime = 0,
    string? LogonId = null,
    bool IsRemoteClient = false,
    bool IsElevated = false);

/// <summary>Resolves the OS-reported identity of the connected client. Returns null when it cannot be established (the caller is then refused).</summary>
public interface ICallerIdentityProvider
{
    CallerIdentity? Identify(NamedPipeServerStream connected);
}

/// <summary>Resolves the OS-reported identity of the pipe server endpoint for client-side mutual authentication.</summary>
public interface IServerIdentityProvider
{
    CallerIdentity? IdentifyServer(NamedPipeClientStream connected);
}

/// <summary>
/// "Is this executable signed/admitted by us?" Injectable so tests use fakes. In production the engine host wires
/// closure-bound verification (<c>ProtectedClosureValidator.CreateClosurePeerVerifier</c>) or pinned signature verification;
/// <see cref="FailClosedSignatureVerifier"/> remains the safe default that rejects every caller if no verifier is supplied.
/// </summary>
public interface ISignatureVerifier
{
    bool IsSignedByUs(string imagePath);
}

/// <summary>
/// "is this client, running from outside the protected install root, the exact release client?" Used only after <see cref="CallerPolicy.IsUnderRoot"/>
/// fails, never instead of the user, session, logon and creation-time checks. Absent (null) means every out-of-root client is refused.
/// </summary>
public interface IPortableClientVerifier
{
    bool IsAdmittedPortableClient(string imagePath);
}

public sealed class FailClosedSignatureVerifier : ISignatureVerifier
{
    public bool IsSignedByUs(string imagePath) => false;
}

public enum CallerVerdict
{
    Allowed,
    UnknownCaller,
    RemoteClient,
    WrongUser,
    WrongLogon,
    WrongSession,
    ProcessIdentityMismatch,
    NotElevatedServer,
    UntrustedLocation,
    BadSignature,
}

/// <summary>
/// Server-side peer checks, all of which must pass:
/// identity known; local client only (not remote); user SID matches launching user;
/// optional logon ID matches launching logon session; Windows session matches launching session;
/// optional process creation identity matches; image lives under an admin-protected install root;
/// and image passes admitted closure / signature verification.
/// </summary>
public sealed class CallerPolicy(
    string expectedUserSid,
    int expectedSessionId,
    IReadOnlyList<string> allowedImageRoots,
    ISignatureVerifier signature,
    string? expectedLogonId = null,
    long? expectedProcessCreationTimeUtcFileTime = null,
    IPortableClientVerifier? portableClients = null)
{
    public CallerVerdict Check(CallerIdentity? caller)
    {
        if (caller is null || string.IsNullOrEmpty(caller.UserSid) || string.IsNullOrEmpty(caller.ImagePath)) return CallerVerdict.UnknownCaller;
        if (caller.IsRemoteClient) return CallerVerdict.RemoteClient;
        if (!string.Equals(caller.UserSid, expectedUserSid, StringComparison.OrdinalIgnoreCase)) return CallerVerdict.WrongUser;
        if (!string.IsNullOrEmpty(expectedLogonId) && !string.Equals(caller.LogonId, expectedLogonId, StringComparison.OrdinalIgnoreCase))
            return CallerVerdict.WrongLogon;
        if (caller.SessionId != expectedSessionId) return CallerVerdict.WrongSession;
        if (expectedProcessCreationTimeUtcFileTime is { } expectedCreate && expectedCreate > 0 && caller.ProcessCreationTimeUtcFileTime != expectedCreate)
            return CallerVerdict.ProcessIdentityMismatch;
        if (!IsUnderRoot(caller.ImagePath, allowedImageRoots))
            return portableClients?.IsAdmittedPortableClient(caller.ImagePath) == true ? CallerVerdict.Allowed : CallerVerdict.UntrustedLocation;
        return signature.IsSignedByUs(caller.ImagePath) ? CallerVerdict.Allowed : CallerVerdict.BadSignature;
    }

    public static bool IsUnderRoot(string imagePath, IReadOnlyList<string> roots)
    {
        string full;
        try { full = Path.GetFullPath(imagePath); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        if (!Path.IsPathFullyQualified(imagePath) || imagePath.StartsWith(@"\\", StringComparison.Ordinal)) return false;   // no relative, UNC or device paths
        foreach (var root in roots)
        {
            var r = Path.GetFullPath(root);
            if (!r.EndsWith(Path.DirectorySeparatorChar)) r += Path.DirectorySeparatorChar;
            if (full.StartsWith(r, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
