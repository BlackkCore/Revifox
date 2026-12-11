using Revifox.Cli;
using Revifox.Windows.Security;

// T4 DLL hijacking mitigation, as in the app and the watcher: restrict the DLL search order before SQLite or any native dependency loads.
NativeDllHardening.Apply();

using var cancel = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancel.Cancel(); };
try
{
    return new CliApp(Console.Out, Console.Error, LiveServices.Create()).Run(args, cancel.Token);
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("cancelled");
    return 1;
}
catch (Exception ex)
{
    // Type name only: messages can contain paths or names.
    Console.Error.WriteLine($"error={ex.GetType().Name}");
    return 1;
}
