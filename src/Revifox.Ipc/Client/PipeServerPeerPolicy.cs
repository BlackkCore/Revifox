namespace Revifox.Ipc.Client;

/// <summary>OS-reported identity of the pipe server process verified by the client before exchanging IPC messages.</summary>
public sealed record ServerPeerIdentity(
    uint ProcessId,
    string UserSid,
    int SessionId,
    string ImagePath,
    long ProcessCreationTimeUtcFileTime = 0,
    string? LogonId = null,
    bool IsRemoteServer = false,
    bool IsElevated = false);

public enum ServerPeerVerdict
{
    Allowed,
    UnknownServer,
    RemoteServer,
    NotElevatedServer,
    ProcessIdentityMismatch,
    UntrustedLocation,
    BadSignature,
}

/// <summary>
/// Client-side mutual authentication policy for verifying the elevated <c>Revifox.Engine.Host.exe</c> owning a named pipe.
/// Lives in <c>Revifox.Ipc.Client</c> so the WPF app never references <c>Revifox.Ipc.Server</c>.
/// </summary>
public sealed class PipeServerPeerPolicy(
    string expectedServerImagePath,
    IReadOnlyList<string> allowedImageRoots,
    Func<string, bool> verifyServerBinary,
    bool requireElevated = true,
    uint? expectedServerProcessId = null,
    long? expectedServerCreationTimeUtcFileTime = null)
{
    public ServerPeerVerdict Check(ServerPeerIdentity? server)
    {
        if (server is null || string.IsNullOrEmpty(server.UserSid) || string.IsNullOrEmpty(server.ImagePath))
            return ServerPeerVerdict.UnknownServer;
        if (server.IsRemoteServer)
            return ServerPeerVerdict.RemoteServer;
        if (requireElevated && !server.IsElevated)
            return ServerPeerVerdict.NotElevatedServer;
        if (expectedServerProcessId is { } expectedPid && server.ProcessId != expectedPid)
            return ServerPeerVerdict.ProcessIdentityMismatch;
        if (expectedServerCreationTimeUtcFileTime is { } expectedCreate && expectedCreate > 0 && server.ProcessCreationTimeUtcFileTime != expectedCreate)
            return ServerPeerVerdict.ProcessIdentityMismatch;
        if (!IsUnderRoot(server.ImagePath, allowedImageRoots))
            return ServerPeerVerdict.UntrustedLocation;

        string normalizedActual, normalizedExpected;
        try
        {
            normalizedActual = Path.GetFullPath(server.ImagePath);
            normalizedExpected = Path.GetFullPath(expectedServerImagePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return ServerPeerVerdict.UntrustedLocation;
        }

        if (!string.Equals(normalizedActual, normalizedExpected, StringComparison.OrdinalIgnoreCase))
            return ServerPeerVerdict.UntrustedLocation;

        return verifyServerBinary(normalizedActual) ? ServerPeerVerdict.Allowed : ServerPeerVerdict.BadSignature;
    }

    private static bool IsUnderRoot(string imagePath, IReadOnlyList<string> roots)
    {
        string full;
        try { full = Path.GetFullPath(imagePath); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        if (!Path.IsPathFullyQualified(imagePath) || imagePath.StartsWith(@"\\", StringComparison.Ordinal)) return false;
        foreach (var root in roots)
        {
            var r = Path.GetFullPath(root);
            if (!r.EndsWith(Path.DirectorySeparatorChar)) r += Path.DirectorySeparatorChar;
            if (full.StartsWith(r, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
