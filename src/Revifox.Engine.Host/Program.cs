using Revifox.Engine.Host;
using Revifox.Windows.Security;

// Apply native DLL search-order hardening immediately at startup (threat T3, M7-1).
NativeDllHardening.Apply();

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

return await EngineHostRunner.RunAsync(args, EngineHostEnvironment.Live(), Console.Out, Console.Error, cts.Token)
    .ConfigureAwait(false);
