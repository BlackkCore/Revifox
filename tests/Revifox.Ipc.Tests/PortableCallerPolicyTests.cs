using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

internal sealed class FakePortable(bool ok) : IPortableClientVerifier
{
    public int Calls;
    public bool IsAdmittedPortableClient(string imagePath) { Calls++; return ok; }
}

/// <summary>the portable-client branch only ever replaces the install-root check, never the user, session, logon or remote checks.</summary>
public class PortableCallerPolicyTests
{
    private const string Me = "S-1-5-21-1-2-3-1001";
    private static readonly string Root = Path.Combine(Path.GetTempPath(), "RevifoxInstall");
    private static readonly string Usb = Path.Combine(Path.GetTempPath(), "usb-stick", "Revifox.App.exe");
    private static CallerIdentity Out() => new(42, Me, 2, Usb);
    private static CallerPolicy Policy(IPortableClientVerifier? portable, bool signed = true) => new(Me, 2, [Root], new FakeSignature(signed), portableClients: portable);

    [Fact]
    public void An_admitted_portable_client_outside_the_install_root_is_allowed_without_the_installed_signature_check()
    {
        var sig = new FakeSignature(false);
        var portable = new FakePortable(true);
        Assert.Equal(CallerVerdict.Allowed, new CallerPolicy(Me, 2, [Root], sig, portableClients: portable).Check(Out()));
        Assert.Equal(1, portable.Calls);
        Assert.Equal(0, sig.Calls);
    }

    [Fact]
    public void An_out_of_root_client_with_no_verifier_or_a_refusing_one_is_still_untrusted()
    {
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy(null).Check(Out()));
        Assert.Equal(CallerVerdict.UntrustedLocation, Policy(new FakePortable(false)).Check(Out()));
    }

    [Fact]
    public void The_portable_verifier_never_overrides_the_user_session_logon_or_remote_checks_and_is_not_asked_first()
    {
        var portable = new FakePortable(true);
        Assert.Equal(CallerVerdict.WrongUser, Policy(portable).Check(Out() with { UserSid = "S-1-5-21-1-2-3-1002" }));
        Assert.Equal(CallerVerdict.WrongSession, Policy(portable).Check(Out() with { SessionId = 3 }));
        Assert.Equal(CallerVerdict.RemoteClient, Policy(portable).Check(Out() with { IsRemoteClient = true }));
        Assert.Equal(CallerVerdict.UnknownCaller, Policy(portable).Check(Out() with { ImagePath = "" }));
        Assert.Equal(0, portable.Calls);
    }

    [Fact]
    public void An_installed_client_does_not_consult_the_portable_verifier()
    {
        var portable = new FakePortable(false);
        Assert.Equal(CallerVerdict.Allowed, Policy(portable).Check(new CallerIdentity(42, Me, 2, Path.Combine(Root, "Revifox.App.exe"))));
        Assert.Equal(0, portable.Calls);
    }
}
