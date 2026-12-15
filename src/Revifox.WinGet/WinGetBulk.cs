using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Revifox.Core;

namespace Revifox.WinGet;

public enum BulkAction { Install, Uninstall }

public enum BulkOutcome { Succeeded, RebootRequired, Failed, TimedOut, Unavailable, AlreadyInstalled, NoUpdateAvailable, PackageNotFound }

public sealed record BulkResult(BulkOutcome Outcome, int ExitCode);

public static class WinGetResultKindExtensions
{
    public static BulkOutcome ToBulkOutcome(this WinGetResultKind kind) => kind switch
    {
        WinGetResultKind.Succeeded => BulkOutcome.Succeeded,
        WinGetResultKind.RestartRequired => BulkOutcome.RebootRequired,
        WinGetResultKind.AlreadyInstalled => BulkOutcome.AlreadyInstalled,
        WinGetResultKind.NoUpdateAvailable => BulkOutcome.NoUpdateAvailable,
        WinGetResultKind.PackageNotFound => BulkOutcome.PackageNotFound,
        _ => BulkOutcome.Failed,
    };
}

/// <summary>
/// One WinGet install or uninstall by exact package id from the official source, with a fixed argument list (no shell, no free text).
/// Installs are not journalled: Uninstall is the way back. The runner is the only thing that touches the OS, so the mapping is testable.
/// </summary>
public static class WinGetBulk
{
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(20);

    /// <summary>Null when the id is not a WinGet package id shape.</summary>
    public static IReadOnlyList<string>? Arguments(BulkAction action, string id)
    {
        if (!WinGetPackageId.IsValid(id) || !Enum.IsDefined(action)) return null;
        // Note: uninstall has no --accept-package-agreements (winget rejects it); both pin the winget source so a store id cannot sneak in.
        return action == BulkAction.Install
            ? ["install", "--id", id, "-e", "--source", "winget", "--scope", "machine", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"]
            : ["uninstall", "--id", id, "-e", "--source", "winget", "--scope", "machine", "--silent", "--accept-source-agreements", "--disable-interactivity"];
    }

    public static async Task<BulkResult> RunAsync(IWinGetProcessRunner runner, BulkAction action, string id, CancellationToken ct)
    {
        if (Arguments(action, id) is not { } args) return new(BulkOutcome.Failed, -1);
        var r = await runner.RunAsync(args, Timeout, ct).ConfigureAwait(false);
        if (!r.Launched) return new(BulkOutcome.Unavailable, r.ExitCode);
        if (r.TimedOut) return new(BulkOutcome.TimedOut, r.ExitCode);
        return new(WinGetExitCodes.Classify(r.ExitCode).ToBulkOutcome(), r.ExitCode);
    }
}

/// <summary>
/// Runs winget for <see cref="WinGetBulk"/> from the protected package folder under Program Files (only the system can write there), never from the per-user alias
/// folder or PATH, because the caller is the elevated engine. Refuses every argument list that is not one of the two bulk shapes.
/// </summary>
public sealed partial class WinGetBulkRunner : IWinGetProcessRunner
{
    private const string Family = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";

    /// <summary>Finds the newest usable App Installer registered to the current account.</summary>
    public static string? Resolve(string? programFiles)
    {
        if (string.IsNullOrEmpty(programFiles)) return null;
        var root = Path.Combine(programFiles, "WindowsApps");
        foreach (var name in ByVersion(FullNames()))
        {
            // Reject loose registrations, alternate volumes and user-controlled installations.
            var expected = Path.Combine(root, name);
            if (!string.Equals(PathOf(name), expected, StringComparison.OrdinalIgnoreCase)) continue;
            var executable = Path.Combine(expected, "winget.exe");
            if (File.Exists(executable)) return executable;
        }
        return null;
    }

    public static string? Newest(IEnumerable<string> fullNames) => ByVersion(fullNames).FirstOrDefault();

    private static IEnumerable<string> ByVersion(IEnumerable<string> names)
    {
        var native = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant();
        return names.Select(name =>
            {
                if (name.Split('_') is ["Microsoft.DesktopAppInstaller", var version, var architecture, "", "8wekyb3d8bbwe"]
                    && (architecture == native || architecture == "x86" || architecture == "x64" && native == "arm64")
                    && Version.TryParse(version, out var parsed) && parsed.Revision >= 0)
                    return (Name: name, Version: parsed, Native: architecture == native);
                return (Name: name, Version: (Version?)null, Native: false);
            })
            .Where(item => item.Version is not null)
            .OrderByDescending(item => item.Version).ThenByDescending(item => item.Native).Select(item => item.Name);
    }

    private static List<string> FullNames()
    {
        uint count = 0, length = 0;
        _ = GetPackagesByPackageFamily(Family, ref count, IntPtr.Zero, ref length, IntPtr.Zero);   // ERROR_INSUFFICIENT_BUFFER with the sizes
        if (count == 0 || length == 0) return [];
        var pointers = Marshal.AllocHGlobal((int)count * IntPtr.Size);
        var text = Marshal.AllocHGlobal((int)length * 2);
        try
        {
            if (GetPackagesByPackageFamily(Family, ref count, pointers, ref length, text) != 0) return [];
            return [.. Enumerable.Range(0, (int)count).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(pointers, i * IntPtr.Size))).OfType<string>()];
        }
        finally { Marshal.FreeHGlobal(pointers); Marshal.FreeHGlobal(text); }
    }

    private static unsafe string? PathOf(string fullName)
    {
        uint length = 0;
        _ = GetPackagePathByFullName(fullName, ref length, null);
        if (length == 0) return null;
        var buffer = new char[length];
        fixed (char* path = buffer)
            return GetPackagePathByFullName(fullName, ref length, path) == 0 ? new string(path) : null;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int GetPackagesByPackageFamily(string familyName, ref uint count, IntPtr fullNames, ref uint bufferLength, IntPtr buffer);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int GetPackagePathByFullName(string fullName, ref uint pathLength, char* path);

    public async Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        if (arguments is not (["install" or "uninstall", "--id", var id, ..]) || WinGetBulk.Arguments(arguments[0] == "install" ? BulkAction.Install : BulkAction.Uninstall, id) is not { } expected
            || !expected.SequenceEqual(arguments))
            return new(false, -1, "", false);
        if (Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) is not { } exe) return new(false, 0, "", false);

        var source = await RunToolAsync(exe, ["source", "export", "winget", "--disable-interactivity"], TimeSpan.FromSeconds(20), ct, captureOutput: true)
            .ConfigureAwait(false);
        if (source.ExitCode != 0 || !IsOfficialSource(source.StdOut))
            return new(false, source.ExitCode, "", false);
        return await RunToolAsync(exe, arguments, timeout, ct).ConfigureAwait(false);
    }

    public static async Task<WinGetProcessResult> RepairSourcesAsync(CancellationToken ct)
    {
        if (Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) is not { } executable)
            return new(false, -1, "", false);
        var reset = await RunToolAsync(executable, ["source", "reset", "--force", "--disable-interactivity"], TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
        return reset is { Launched: true, ExitCode: 0, TimedOut: false }
            ? await RunToolAsync(executable, ["source", "update", "--name", "winget", "--disable-interactivity"], TimeSpan.FromMinutes(5), ct).ConfigureAwait(false)
            : reset;
    }

    private static bool IsOfficialSource(string text)
    {
        try
        {
            using var json = JsonDocument.Parse(text);
            var source = json.RootElement;
            return source.GetProperty("Name").GetString() == "winget"
                && source.GetProperty("Arg").GetString() == "https://cdn.winget.microsoft.com/cache"
                && source.GetProperty("Type").GetString() == "Microsoft.PreIndexed.Package"
                && source.GetProperty("Identifier").GetString() == "Microsoft.Winget.Source_8wekyb3d8bbwe"
                && source.GetProperty("TrustLevel").EnumerateArray().Any(v => v.GetString() == "StoreOrigin");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException) { return false; }
    }

    private static async Task<WinGetProcessResult> RunToolAsync(
        string exe, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, bool captureOutput = false)
    {
        ct.ThrowIfCancellationRequested();
        var start = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        start.Environment["PATH"] = Environment.SystemDirectory;
        foreach (var a in arguments) start.ArgumentList.Add(a);
        Process? process;
        try { process = Process.Start(start); }
        catch (Win32Exception) { return new(false, 0, "", false); }
        if (process is null) return new(false, 0, "", false);
        using (process)
        {
            process.StandardInput.Close();
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            using var output = new MemoryStream();
            var drain = Task.WhenAll(
                captureOutput ? CaptureAsync(process.StandardOutput.BaseStream, output, limit) : process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, limit.Token),
                process.StandardError.BaseStream.CopyToAsync(Stream.Null, limit.Token));
            try
            {
                await Task.WhenAll(process.WaitForExitAsync(limit.Token), drain).ConfigureAwait(false);
                return new(true, process.ExitCode, captureOutput ? System.Text.Encoding.UTF8.GetString(output.ToArray()).TrimStart('\uFEFF') : "", false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or InvalidDataException or IOException)
            {
                try { process.Kill(entireProcessTree: true); } catch (Exception killError) when (killError is InvalidOperationException or Win32Exception) { /* already gone */ }
                ct.ThrowIfCancellationRequested();
                return new(true, -1, "", true);
            }
        }
    }

    private static async Task CaptureAsync(Stream input, MemoryStream output, CancellationTokenSource limit)
    {
        var buffer = new byte[4096];
        int read;
        while ((read = await input.ReadAsync(buffer, limit.Token).ConfigureAwait(false)) != 0)
        {
            if (output.Length + read > 65536)
            {
                limit.Cancel();
                throw new InvalidDataException("WinGet source output exceeded its limit.");
            }
            output.Write(buffer, 0, read);
        }
    }
}
