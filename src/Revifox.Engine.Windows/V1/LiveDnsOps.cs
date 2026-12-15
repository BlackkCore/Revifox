using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace Revifox.Engine.Windows.V1;

public sealed partial class LiveWindowsBackend
{
    private const string TcpipInterfaces = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
    private const string Tcpip6Interfaces = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\";

    public IReadOnlyList<DnsAdapterState> ReadDnsAdapters()
    {
        var list = new List<DnsAdapterState>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel
                    || !nic.Supports(NetworkInterfaceComponent.IPv4))
                    continue;
                var props = nic.GetIPProperties();
                if (props.GetIPv4Properties() is not { } v4) continue;
                int? v6Index = nic.Supports(NetworkInterfaceComponent.IPv6) && props.GetIPv6Properties() is { } p6 ? p6.Index : null;
                list.Add(new DnsAdapterState(nic.Id, nic.Name, v4.Index, v6Index,
                    ReadNameServers(TcpipInterfaces + nic.Id), v6Index is null ? [] : ReadNameServers(Tcpip6Interfaces + nic.Id)));
            }
        }
        catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException or System.Security.SecurityException) { }
        return list;
    }

    // NameServer holds only servers set by hand (DHCP ones live in DhcpNameServer), which is what Undo must put back.
    private static IReadOnlyList<string> ReadNameServers(string subKey)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            var raw = key?.GetValue("NameServer") as string;
            return string.IsNullOrWhiteSpace(raw)
                ? []
                : raw.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(a => IPAddress.TryParse(a, out _)).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return []; }
    }

    public bool SetDnsServers(string adapterId, IReadOnlyList<string> v4, IReadOnlyList<string> v6)
    {
        var adapter = ReadDnsAdapters().FirstOrDefault(a => a.Id.Equals(adapterId, StringComparison.OrdinalIgnoreCase));
        if (adapter is null) return false;
        var ok = SetFamily("ipv4", adapter.V4Index, v4);
        if (adapter.V6Index is { } i6) ok &= SetFamily("ipv6", i6, v6);
        _ = RunSystemTool("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(15));
        return ok;
    }

    internal bool SetFamilyForTest(string family, int index, IReadOnlyList<string> servers) => SetFamily(family, index, servers);

    private bool SetFamily(string family, int index, IReadOnlyList<string> servers)
    {
        var name = "name=" + index.ToString(CultureInfo.InvariantCulture);
        if (servers.Count == 0)
            return RunSystemTool("netsh.exe", ["interface", family, "set", "dnsservers", name, "source=dhcp"], TimeSpan.FromSeconds(15)).ExitCode == 0;

        var ok = RunSystemTool("netsh.exe", ["interface", family, "set", "dnsservers", name, "source=static", "address=" + servers[0], "register=primary", "validate=no"], TimeSpan.FromSeconds(15)).ExitCode == 0;
        for (var i = 1; ok && i < servers.Count; i++)
            ok = RunSystemTool("netsh.exe", ["interface", family, "add", "dnsservers", name, "address=" + servers[i], "index=" + (i + 1).ToString(CultureInfo.InvariantCulture), "validate=no"], TimeSpan.FromSeconds(15)).ExitCode == 0;
        return ok;
    }

    // Task definitions are plain files under System32\Tasks named like the task, so listing them needs no schtasks output (which is translated).
    public IReadOnlyList<string> EnumerateTaskPaths(string folder)
    {
        try
        {
            var tasksRoot = Path.Combine(Environment.SystemDirectory, "Tasks");
            var dir = Path.Combine(tasksRoot, folder.Trim('\\'));
            if (!Directory.Exists(dir)) return [];
            return Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })
                .Select(f => "\\" + Path.GetRelativePath(tasksRoot, f))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}
