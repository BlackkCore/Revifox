using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Revifox.Engine.Windows;

internal static class BoundedWindowsTool
{
    private const int MaxOutputChars = 4 * 1024 * 1024;

    internal static (int ExitCode, string StdOut, string StdErr, bool Cancelled) Run(
        ProcessStartInfo start, TimeSpan timeout, CancellationToken ct) =>
        RunAsync(start, timeout, ct).GetAwaiter().GetResult();

    private static async Task<(int ExitCode, string StdOut, string StdErr, bool Cancelled)> RunAsync(
        ProcessStartInfo start, TimeSpan timeout, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return (-1, "", "Cancelled before process start.", true);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("The Windows tool did not start.");
        var stdout = start.RedirectStandardOutput ? ReadAsync(process.StandardOutput, limit) : Task.FromResult("");
        var stderr = ReadAsync(process.StandardError, limit);
        try
        {
            await Task.WhenAll(process.WaitForExitAsync(limit.Token), stdout, stderr)
                .WaitAsync(limit.Token).ConfigureAwait(false);
            return (process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false), false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or InvalidDataException)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (Exception killError) when (killError is InvalidOperationException or Win32Exception) { }
            return (-1, "", "The command was interrupted or exceeded its time or output budget. Recheck the target state.", ct.IsCancellationRequested);
        }
    }

    private static async Task<string> ReadAsync(TextReader reader, CancellationTokenSource limit)
    {
        var output = new StringBuilder();
        var buffer = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(buffer, limit.Token).ConfigureAwait(false)) != 0)
        {
            if (output.Length + read > MaxOutputChars)
            {
                limit.Cancel();
                throw new InvalidDataException("Windows tool output exceeded the limit.");
            }
            output.Append(buffer, 0, read);
        }
        return output.ToString();
    }
}
