using System.Diagnostics;
using System.Text;

namespace Revifox.Diagnostics;

/// <summary>How one launched process ended. <see cref="Stdout"/> is capped; it is only meaningful for <see cref="Started"/> processes.</summary>
public sealed record ProcessOutcome(bool Started, bool TimedOut, int ExitCode, string Stdout);

/// <summary>Starts a program and waits for it; the real one is <see cref="ProcessLauncher"/>, tests use fakes.</summary>
public interface IProcessLauncher
{
    ProcessOutcome Run(string exePath, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default);
}

/// <summary>Runs an exe directly (no shell, no window, absolute path as given, nothing inherited from a PATH search); a timeout kills the process tree.</summary>
public sealed class ProcessLauncher : IProcessLauncher
{
    public const int MaxStdoutChars = 4096;

    public ProcessOutcome Run(string exePath, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default)
    {
        var info = new ProcessStartInfo(exePath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in args) info.ArgumentList.Add(a);
        Process? p = null;
        try { p = Process.Start(info); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or FileNotFoundException) { }
        if (p is null) return new ProcessOutcome(false, false, -1, "");
        using (p)
        {
            var read = p.StandardOutput.ReadToEndAsync(CancellationToken.None);
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(timeout);
                try
                {
                    p.WaitForExitAsync(cts.Token).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException)
                {
                    try { p.Kill(entireProcessTree: true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                    p.WaitForExit(1000);
                    return new ProcessOutcome(true, true, -1, "");
                }
                var text = read.Wait(1000) ? read.Result : "";
                return new ProcessOutcome(true, false, p.ExitCode, text.Length > MaxStdoutChars ? text[..MaxStdoutChars] : text);
            }
            catch (AggregateException) { return new ProcessOutcome(true, false, p.HasExited ? p.ExitCode : -1, ""); }
        }
    }
}
