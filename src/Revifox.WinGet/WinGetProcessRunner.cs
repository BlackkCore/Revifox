using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Revifox.WinGet;

/// <summary>
/// Runs <c>winget.exe</c> from the current user's app-execution alias folder only (never a bare name, so the app folder, the working directory and PATH are never searched), as the
/// current user (no Verb, so never elevated), with a fixed argument list, no shell, no stdin, a capped output and a hard timeout after which the whole process tree is killed.
/// A winget that is not there or cannot be started at all is "not installed".
/// </summary>
public sealed class WinGetProcessRunner : IWinGetProcessRunner
{
    /// <summary>More standard output than this is not a winget table we would trust: the run is killed and reported as failed.</summary>
    public const int MaxStdOutChars = 4 * 1024 * 1024;

    /// <summary><c>&lt;localAppData&gt;\Microsoft\WindowsApps\winget.exe</c> when it exists, otherwise null.</summary>
    public static string? Resolve(string? localAppData)
    {
        if (string.IsNullOrEmpty(localAppData)) return null;
        var path = Path.Combine(localAppData, "Microsoft", "WindowsApps", "winget.exe");
        return File.Exists(path) ? path : null;
    }

    /// <summary>Reads to the end, or returns null as soon as more than <paramref name="maxChars"/> arrive.</summary>
    public static async Task<string?> ReadCappedAsync(TextReader reader, int maxChars, CancellationToken ct)
    {
        var text = new StringBuilder();
        var buffer = new char[8192];
        int n;
        while ((n = await reader.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            if (text.Length + n > maxChars) return null;
            text.Append(buffer, 0, n);
        }
        return text.ToString();
    }

    public async Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        // The per-user alias is used for discovery only. Lifecycle requires a separately admitted provider.
        if (arguments is not (["upgrade", "--disable-interactivity"]
            or ["source", "list", "--disable-interactivity"]
            or ["export", "-o", _, "--include-versions", "--disable-interactivity"]
            or ["search", "--query", _, "--source", _, "--count", _, "--disable-interactivity"]
            or ["show", "--id", _, "--exact", "--source", _, "--disable-interactivity"]))
            return new(false, -1, "", false);

        ct.ThrowIfCancellationRequested();
        var exe = Resolve(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))
            ?? WinGetBulkRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        if (exe is null) return new(false, 0, "", false);
        var start = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in arguments) start.ArgumentList.Add(a);

        Process? process;
        try { process = Process.Start(start); }
        catch (Win32Exception) { return new(false, 0, "", false); }
        if (process is null) return new(false, 0, "", false);

        using (process)
        {
            process.StandardInput.Close(); // an unexpected prompt sees end-of-input instead of waiting
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            var stdout = ReadCappedAsync(process.StandardOutput, MaxStdOutChars, limit.Token);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, limit.Token); // drained (and dropped) so a full pipe cannot stall winget
            try
            {
                // Whichever ends first: the exit, or the output going over the cap (winget would then block on the full pipe until the timeout).
                await Task.WhenAny(process.WaitForExitAsync(limit.Token), stdout).ConfigureAwait(false);
                // Bounded by the timeout too: a grandchild that inherited the pipe must not hold the read open forever.
                var text = await stdout.WaitAsync(limit.Token).ConfigureAwait(false);
                if (text is null)
                {
                    Kill(process);
                    return new(true, -1, "", false);
                }
                await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
                return new(true, process.ExitCode, text, false);
            }
            catch (OperationCanceledException)
            {
                Kill(process);
                ct.ThrowIfCancellationRequested();
                _ = stdout.Exception; _ = stderr.Exception; // observed, the kill above ends the reads
                return new(true, -1, "", true);
            }
        }
    }

    private static void Kill(Process process)
    {
        try { process.Kill(entireProcessTree: true); } catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { /* already gone */ }
    }
}
