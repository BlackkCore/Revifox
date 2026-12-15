using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Revifox.Core;

namespace Revifox.WinGet;

public enum DualContextAction { Install, Update, Uninstall }

public enum ExecutionAccountContext { MachineElevated, InteractiveUser }

public sealed record DualContextWinGetResult(
    string PackageId,
    DualContextAction Action,
    BulkOutcome Outcome,
    int ExitCode,
    ExecutionAccountContext ContextUsed,
    string Detail);

public interface IDualContextProcessLauncher
{
    bool IsInteractiveUserDifferentFromProcess();
    Task<WinGetProcessResult> RunElevatedAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct);
    Task<WinGetProcessResult> RunAsInteractiveUserAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct);
}

/// <summary>
/// Automatically handles machine-scoped and user-scoped WinGet operations without exposing a manual scope switch to users.
/// <para>
/// - Machine-scoped packages run elevated with <c>--scope machine</c>.
/// - User-scoped packages run under the real interactive logged-in user's desktop token (via <c>explorer.exe</c> primary token + <c>CreateProcessWithTokenW</c>)
///   with <c>--scope user</c>, so user applications NEVER accidentally install into the elevated Administrator profile.
/// </para>
/// </summary>
public sealed class WinGetDualContextBroker
{
    // Well-known user-scoped packages so detection stays fast even if `winget show` omits Scope.
    private static readonly HashSet<string> KnownUserScopedPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "Discord.Discord",
        "Spotify.Spotify",
        "Telegram.TelegramDesktop",
        "Obsidian.Obsidian",
        "Microsoft.VisualStudioCode",
        "WhatsApp.WhatsApp",
        "Zoom.Zoom",
        "SlackTechnologies.Slack",
        "OpenWhisperSystems.Signal",
        "Valve.Steam",
    };

    private readonly IDualContextProcessLauncher _launcher;
    private readonly TimeSpan _timeout;

    public WinGetDualContextBroker(IDualContextProcessLauncher? launcher = null, TimeSpan? timeout = null)
    {
        _launcher = launcher ?? new WindowsDualContextWinGetLauncher();
        _timeout = timeout ?? TimeSpan.FromMinutes(20);
    }

    /// <summary>Inspects whether <paramref name="packageId"/> is user-scoped or machine-scoped via <c>winget show</c>.</summary>
    public async Task<WinGetInstallScope> DetectPackageScopeAsync(string packageId, CancellationToken ct = default)
    {
        if (!WinGetPackageId.IsValid(packageId)) return WinGetInstallScope.Unknown;
        if (KnownUserScopedPackages.Contains(packageId)) return WinGetInstallScope.User;

        IReadOnlyList<string> showArgs = ["show", "--id", packageId, "-e", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"];
        var res = await _launcher.RunElevatedAsync(showArgs, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (res.Launched && res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StdOut))
        {
            foreach (var raw in res.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var line = raw.Trim();
                if (line.StartsWith("Installer Type:", StringComparison.OrdinalIgnoreCase)
                    && line.Contains("portable", StringComparison.OrdinalIgnoreCase))
                    return WinGetInstallScope.User;

                if (line.StartsWith("Scope:", StringComparison.OrdinalIgnoreCase))
                {
                    var val = line["Scope:".Length..].Trim();
                    if (val.Equals("user", StringComparison.OrdinalIgnoreCase)) return WinGetInstallScope.User;
                    if (val.Equals("machine", StringComparison.OrdinalIgnoreCase)) return WinGetInstallScope.Machine;
                }
            }
        }
        return WinGetInstallScope.Machine;
    }

    public static IReadOnlyList<string>? BuildArguments(DualContextAction action, string packageId, WinGetInstallScope scope)
    {
        if (!WinGetPackageId.IsValid(packageId)) return null;

        var verb = action switch
        {
            DualContextAction.Install => "install",
            DualContextAction.Update => "upgrade",
            DualContextAction.Uninstall => "uninstall",
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };

        var args = new List<string>
        {
            verb,
            "--id", packageId,
            "-e",
            "--source", "winget",
            "--silent",
            "--accept-source-agreements",
            "--disable-interactivity",
        };

        if (action is DualContextAction.Install or DualContextAction.Update)
            args.Add("--accept-package-agreements");

        if (scope == WinGetInstallScope.Machine)
        {
            args.Add("--scope");
            args.Add("machine");
        }
        else if (scope == WinGetInstallScope.User)
        {
            args.Add("--scope");
            args.Add("user");
        }

        return args;
    }

    public async Task<DualContextWinGetResult> ExecuteAsync(DualContextAction action, string packageId, CancellationToken ct = default)
    {
        if (!WinGetPackageId.IsValid(packageId))
            return new(packageId, action, BulkOutcome.Failed, -1, ExecutionAccountContext.MachineElevated, RuntimeText.T("wg.badPackageId", "Invalid WinGet package ID."));

        var scope = await DetectPackageScopeAsync(packageId, ct).ConfigureAwait(false);

        if (scope == WinGetInstallScope.User)
        {
            var userArgs = BuildArguments(action, packageId, WinGetInstallScope.User)!;
            var userRes = await _launcher.RunAsInteractiveUserAsync(userArgs, _timeout, ct).ConfigureAwait(false);
            if (!userRes.Launched || !NeedsOtherContext(action, userRes.ExitCode))
                return MapResult(packageId, action, userRes, ExecutionAccountContext.InteractiveUser);

            // The user-scope attempt found nothing it could use: try the default scope under the interactive user (still NEVER installing a user app into the Admin account).
            var fallbackArgs = BuildArguments(action, packageId, WinGetInstallScope.Unknown)!;
            var fallbackRes = await _launcher.RunAsInteractiveUserAsync(fallbackArgs, _timeout, ct).ConfigureAwait(false);
            if (!fallbackRes.Launched || !NeedsOtherContext(action, fallbackRes.ExitCode))
                return MapResult(packageId, action, fallbackRes, ExecutionAccountContext.InteractiveUser);

            // If truly a machine-only package, run elevated with --scope machine.
            var machineArgs = BuildArguments(action, packageId, WinGetInstallScope.Machine)!;
            var machineRes = await _launcher.RunElevatedAsync(machineArgs, _timeout, ct).ConfigureAwait(false);
            return MapResult(packageId, action, machineRes, ExecutionAccountContext.MachineElevated);
        }
        else
        {
            var machineArgs = BuildArguments(action, packageId, WinGetInstallScope.Machine)!;
            var machineRes = await _launcher.RunElevatedAsync(machineArgs, _timeout, ct).ConfigureAwait(false);
            if (!machineRes.Launched || !NeedsOtherContext(action, machineRes.ExitCode))
                return MapResult(packageId, action, machineRes, ExecutionAccountContext.MachineElevated);

            // Package only has a user-scoped installer (or is installed per user) -> automatically switch to the real interactive user context.
            var userArgs = BuildArguments(action, packageId, WinGetInstallScope.User)!;
            var userRes = await _launcher.RunAsInteractiveUserAsync(userArgs, _timeout, ct).ConfigureAwait(false);
            if (userRes.Launched && NeedsOtherContext(action, userRes.ExitCode))
            {
                var plainArgs = BuildArguments(action, packageId, WinGetInstallScope.Unknown)!;
                userRes = await _launcher.RunAsInteractiveUserAsync(plainArgs, _timeout, ct).ConfigureAwait(false);
            }
            return MapResult(packageId, action, userRes, ExecutionAccountContext.InteractiveUser);
        }
    }

    /// <summary>
    /// True when this attempt says nothing about the package itself, only that the scope was wrong: no installer fits it, or (for upgrade/uninstall) winget
    /// found no such package in this scope. "Not found" is only reported to the user once every context has been tried.
    /// </summary>
    private static bool NeedsOtherContext(DualContextAction action, int exitCode) =>
        WinGetExitCodes.Classify(exitCode) is WinGetResultKind.NoApplicableInstaller
        || (action != DualContextAction.Install && WinGetExitCodes.Classify(exitCode) is WinGetResultKind.PackageNotFound);

    private static DualContextWinGetResult MapResult(string packageId, DualContextAction action, WinGetProcessResult r, ExecutionAccountContext ctx)
    {
        if (!r.Launched)
            return new(packageId, action, BulkOutcome.Unavailable, r.ExitCode, ctx,
                string.IsNullOrWhiteSpace(r.StdOut) ? RuntimeText.T("winget.unavailable", "WinGet executable is unavailable.") : r.StdOut);
        if (r.TimedOut)
            return new(packageId, action, BulkOutcome.TimedOut, r.ExitCode, ctx, RuntimeText.T("winget.timeout", "WinGet operation timed out."));

        var kind = WinGetExitCodes.Classify(r.ExitCode);
        var outcome = kind.ToBulkOutcome();
        var detail = kind switch
        {
            WinGetResultKind.Succeeded => ctx == ExecutionAccountContext.InteractiveUser
                ? RuntimeText.T("winget.doneUser", "Completed (user profile).")
                : RuntimeText.T("winget.doneSystem", "Completed (system-wide)."),
            WinGetResultKind.RestartRequired => RuntimeText.T("winget.restart", "Completed. Restart Windows to finish."),
            WinGetResultKind.AlreadyInstalled => RuntimeText.T("winget.already", "Already installed. Nothing to do."),
            WinGetResultKind.NoUpdateAvailable => RuntimeText.T("winget.noUpdate", "No newer version is available."),
            WinGetResultKind.PackageNotFound when action == DualContextAction.Uninstall => RuntimeText.T("winget.notInstalled", "Not installed."),
            WinGetResultKind.PackageNotFound => RuntimeText.T("winget.notFound", "WinGet found no package with this id."),
            WinGetResultKind.NoApplicableInstaller => RuntimeText.T("winget.noInstaller", "No installer fits this version of Windows or this install scope."),
            _ => RuntimeText.T("winget.exit", "WinGet exited with code 0x{0}.", r.ExitCode.ToString("X8")),
        };
        return new(packageId, action, outcome, r.ExitCode, ctx, detail);
    }
}

/// <summary>
/// Live Windows launcher for <see cref="WinGetDualContextBroker"/>:
/// - Elevated calls invoke verified <c>winget.exe</c> directly.
/// - Interactive-user calls duplicate the active desktop shell's (<c>explorer.exe</c>) non-elevated user token
///   and launch <c>winget.exe</c> via <c>CreateProcessWithTokenW</c> with that user's environment block so
///   user-scoped apps always land in the logged-in user's profile, never Administrator's.
/// </summary>
public sealed partial class WindowsDualContextWinGetLauncher : IDualContextProcessLauncher
{
    public bool IsInteractiveUserDifferentFromProcess()
    {
        var currentSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        var shellSid = TryGetDesktopShellUserSid();
        return !string.IsNullOrEmpty(shellSid) && !string.Equals(shellSid, currentSid, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The only winget this elevated process may run: the App Installer package under Program Files\WindowsApps, which only the system can write.
    /// Never the per-user alias folder or PATH, whatever a standard user could place there would otherwise run as administrator. Null when winget is absent.
    /// </summary>
    public static string? ResolveWinGetExe() => WinGetBulkRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

    public Task<WinGetProcessResult> RunElevatedAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct) =>
        RunDirectAsync(ResolveWinGetExe(), args, timeout, ct);

    public async Task<WinGetProcessResult> RunAsInteractiveUserAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct)
    {
        var packageExe = ResolveWinGetExe();
        if (string.IsNullOrEmpty(packageExe))
            return new(false, -1, "", false);

        // Under the desktop user's own token the user's alias is safe to use (it runs with that user's rights, not ours); it is only usable when the user is the process's account.
        var sameUser = !IsInteractiveUserDifferentFromProcess();
        var alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "winget.exe");
        var interactiveExe = sameUser && File.Exists(alias) ? alias : packageExe;

        if (TryStartAsDesktopUser(interactiveExe, args, out var pid, out var procHandle))
        {
            try
            {
                var exit = await WaitForHandleAndExitCodeAsync(procHandle, timeout, ct).ConfigureAwait(false);
                if (exit.TimedOut)
                {
                    try { Process.GetProcessById(pid).Kill(entireProcessTree: true); } catch { }
                    return new(true, -1, "", true);
                }
                return new(true, exit.ExitCode, "", false);
            }
            finally
            {
                CloseHandle(procHandle);
            }
        }

        // If the interactive user IS a different user than the elevated admin account, REFUSE to silently install into Admin!
        if (!sameUser)
            return new(false, -1, RuntimeText.T("winget.refusedAdmin", "Refused to install a user-scoped app into the elevated Administrator profile."), false);

        // Same user and no desktop token available: run the protected package copy (never the alias) in this process.
        return await RunDirectAsync(packageExe, args, timeout, ct).ConfigureAwait(false);
    }

    private static async Task<WinGetProcessResult> RunDirectAsync(string? exe, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(exe)) return new(false, -1, "", false);
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        Process? proc;
        try { proc = Process.Start(psi); }
        catch (Win32Exception) { return new(false, -1, "", false); }
        if (proc is null) return new(false, -1, "", false);

        using (proc)
        {
            proc.StandardInput.Close();
            var stdoutBuf = new StringBuilder();
            var stderrBuf = new StringBuilder();
            proc.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (stdoutBuf) stdoutBuf.AppendLine(e.Data); };
            proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (stderrBuf) stderrBuf.AppendLine(e.Data); };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            try
            {
                await proc.WaitForExitAsync(limit.Token).ConfigureAwait(false);
                var exitCode = proc.ExitCode;
                // Wait briefly for any trailing async line events without blocking forever on grandchild-inherited pipes.
                await Task.Delay(150, CancellationToken.None).ConfigureAwait(false);
                string stdout;
                lock (stdoutBuf) stdout = stdoutBuf.ToString();
                return new(true, exitCode, stdout, false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                ct.ThrowIfCancellationRequested();
                string partial;
                lock (stdoutBuf) partial = stdoutBuf.ToString();
                return new(true, -1, partial, true);
            }
        }
    }

    /// <summary>Starts <paramref name="exe"/> without waiting, under the desktop user's own non-elevated token (so a link opens in a browser that is not running as administrator).</summary>
    public static bool TryLaunchAsDesktopUser(string exe, IReadOnlyList<string> args)
    {
        if (!TryStartAsDesktopUser(exe, args, out _, out var handle)) return false;
        CloseHandle(handle);
        return true;
    }

    private static bool TryStartAsDesktopUser(string exe, IReadOnlyList<string> args, out int pid, out IntPtr processHandle)
    {
        pid = 0;
        processHandle = IntPtr.Zero;

        var sessionId = Process.GetCurrentProcess().SessionId; // this app's own session, so Remote Desktop works (the console session is somebody else's there)

        Process? explorer = null;
        try
        {
            explorer = Process.GetProcessesByName("explorer").FirstOrDefault(p => p.SessionId == sessionId);
            if (explorer is null) return false;

            if (!OpenProcessToken(explorer.Handle, TokenDuplicate | TokenQuery | TokenAssignPrimary, out var shellToken))
                return false;

            try
            {
                if (!DuplicateTokenEx(shellToken, MaximumAllowed, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out var primaryToken))
                    return false;

                try
                {
                    IntPtr envBlock = IntPtr.Zero;
                    _ = CreateEnvironmentBlock(out envBlock, primaryToken, false);
                    try
                    {
                        var cmdLine = QuoteArg(exe) + " " + string.Join(" ", args.Select(QuoteArg));
                        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), dwFlags = 0x00000001, wShowWindow = 0 };
                        const uint flags = CreateNoWindow | CreateUnicodeEnvironment;
                        if (!CreateProcessWithTokenW(primaryToken, LogonWithProfile, exe, cmdLine, flags, envBlock, Environment.SystemDirectory, ref si, out var pi))
                            return false;

                        CloseHandle(pi.hThread);
                        pid = pi.dwProcessId;
                        processHandle = pi.hProcess;
                        return true;
                    }
                    finally
                    {
                        if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
                    }
                }
                finally { CloseHandle(primaryToken); }
            }
            finally { CloseHandle(shellToken); }
        }
        catch { return false; }
        finally { explorer?.Dispose(); }
    }

    private static Task<(int ExitCode, bool TimedOut)> WaitForHandleAndExitCodeAsync(IntPtr procHandle, TimeSpan timeout, CancellationToken ct) =>
        Task.Run(() =>
        {
            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < timeout)
            {
                ct.ThrowIfCancellationRequested();
                var wait = WaitForSingleObject(procHandle, 250);
                if (wait == 0)
                {
                    GetExitCodeProcess(procHandle, out var code);
                    return (unchecked((int)code), false);
                }
            }
            return (-1, true);
        }, ct);

    private static string? TryGetDesktopShellUserSid()
    {
        var sessionId = Process.GetCurrentProcess().SessionId;
        try
        {
            foreach (var p in Process.GetProcessesByName("explorer"))
            {
                using (p)
                {
                    if (p.SessionId != sessionId) continue;
                    if (!OpenProcessToken(p.Handle, TokenQuery, out var tok)) continue;
                    try { using var id = new WindowsIdentity(tok); return id.User?.Value; }
                    finally { CloseHandle(tok); }
                }
            }
        }
        catch { }
        return null;
    }

    internal static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        if (!arg.Any(c => char.IsWhiteSpace(c) || c == '"')) return arg;
        // Standard Win32 CommandLineToArgvW quoting: only double backslashes immediately before '"' or closing '"'.
        var sb = new StringBuilder(arg.Length + 4);
        sb.Append('"');
        var backslashes = 0;
        foreach (var c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0) { sb.Append('\\', backslashes); backslashes = 0; }
                sb.Append(c);
            }
        }
        if (backslashes > 0) sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint MaximumAllowed = 0x02000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint LogonWithProfile = 0x00000001;
    private const uint CreateNoWindow = 0x08000000;
    private const uint CreateUnicodeEnvironment = 0x00000400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int impersonationLevel, int tokenType, out IntPtr phNewToken);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithTokenW(IntPtr hToken, uint dwLogonFlags, string? lpApplicationName, string lpCommandLine, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, [MarshalAs(UnmanagedType.Bool)] bool bInherit);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
