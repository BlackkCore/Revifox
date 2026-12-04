using System.IO.Pipes;

namespace Revifox.Ipc.Server;

/// <summary>Who is on the other end of the pipe, as the OS (not the message) says. The SID is its string form (S-1-5-21-...).</summary>
public sealed record CallerIdentity(uint ProcessId, string UserSid, int SessionId, string ImagePath);

/// <summary>Resolves the OS-reported identity of the connected client. Returns null when it cannot be established (the caller is then refused).</summary>
public interface ICallerIdentityProvider
{
    CallerIdentity? Identify(NamedPipeServerStream connected);
}

/// <summary>
/// "Is this executable signed by us?" Injectable so tests use fakes. In production the engine host wires
/// <c>WinVerifyTrustSignatureVerifier</c> with pinned publisher SHA-256 thumbprints; <see cref="FailClosedSignatureVerifier"/>
/// remains the safe default that rejects every caller if no verifier is supplied.
/// </summary>
public interface ISignatureVerifier
{
    bool IsSignedByUs(string imagePath);
}

public sealed class FailClosedSignatureVerifier : ISignatureVerifier
{
    public bool IsSignedByUs(string imagePath) => false;
}

public enum CallerVerdict { Allowed, UnknownCaller, WrongUser, WrongSession, UntrustedLocation, BadSignature }

/// <summary>
/// The caller checks (threat T1), in this order, all of which must pass: the identity is known; the user SID is exactly the launching user's;
/// the Windows session is exactly the launching session; the image lives under an install root ordinary users cannot write (full-path
/// comparison after normalisation, trailing separator so "Program Files\RevifoxEvil" is not "Program Files\Revifox"); the image is signed
/// by us. The launching SID/session and the roots are given by the engine host (from how the UI started it), never by a message.
/// Residual: the PID is resolved after the connection, so a client that exits and whose PID is reused in that window could be mis-identified;
/// the SID and session checks on the new process still apply (documented in the threat model follow-up).
/// </summary>
public sealed class CallerPolicy(string expectedUserSid, int expectedSessionId, IReadOnlyList<string> allowedImageRoots, ISignatureVerifier signature)
{
    public CallerVerdict Check(CallerIdentity? caller)
    {
        if (caller is null || string.IsNullOrEmpty(caller.UserSid) || string.IsNullOrEmpty(caller.ImagePath)) return CallerVerdict.UnknownCaller;
        if (!string.Equals(caller.UserSid, expectedUserSid, StringComparison.OrdinalIgnoreCase)) return CallerVerdict.WrongUser;
        if (caller.SessionId != expectedSessionId) return CallerVerdict.WrongSession;
        if (!IsUnderRoot(caller.ImagePath, allowedImageRoots)) return CallerVerdict.UntrustedLocation;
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
