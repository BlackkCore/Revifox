using Revifox.Engine.Host;
using Revifox.Core;
using Revifox.Updater;
using Revifox.Windows.Security;

if (NativeHostLoader.Enabled)
{
    if (!NativeHostLoader.RestrictLoading() || !DirectoryAclGuard.IsCurrentProcessAdministrator())
    {
        Console.Error.WriteLine("Refused: native Windows host loader or elevated administrator identity is unavailable.");
        return EngineHostRunner.ExitSecurityOrRuntimeError;
    }
}
else
    NativeDllHardening.Apply();

// refuse hostile pre-Main runtime activation variables immediately at process start.
var activationAudit = PreMainActivationGuard.AuditEnvironment();
if (!activationAudit.IsSafe)
{
    Console.Error.WriteLine("Refused: " + string.Join(" ", activationAudit.Violations));
    return EngineHostRunner.ExitSecurityOrRuntimeError;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

try
{
    using var activation = NativeHostLoader.Enabled ? ProtectedNativeInstall.OpenHostActivationLock(
        Path.GetDirectoryName(Environment.ProcessPath!)!, AppPaths.DefaultEngineDataDirectory) : null;
    return await EngineHostRunner.RunAsync(args, EngineHostEnvironment.Live(), Console.Out, Console.Error, cts.Token)
        .ConfigureAwait(false);
}
catch (Exception ex) when (NativeHostLoader.Enabled && (ex is IOException or InvalidDataException or UnauthorizedAccessException
    or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or ArgumentException
    or DllNotFoundException or EntryPointNotFoundException or TypeInitializationException or Revifox.Engine.JournalTamperedException))
{
    Console.Error.WriteLine("Refused native engine activation: " + ex.Message);
    return EngineHostRunner.ExitSecurityOrRuntimeError;
}
