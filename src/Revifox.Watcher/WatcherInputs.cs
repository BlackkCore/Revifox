using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Watcher;

/// <summary>Everything the watcher reads from the machine, as seams so tests run on fakes. Registry, event log, Startup folders, power and uptime.</summary>
public sealed record WatcherInputs(IEventSource Events, IRegistryReader Registry, IDirectoryLister StartupFolders,
    Func<ReaderResult<PowerState>> Power, Func<long> UptimeSeconds)
{
    public static WatcherInputs Windows() => new(new WindowsEventSource(), new WindowsRegistryReader(), new WindowsDirectoryLister(),
        PowerStateReader.Read, static () => Environment.TickCount64 / 1000);
}
