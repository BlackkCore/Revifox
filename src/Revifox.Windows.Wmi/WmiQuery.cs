using System.Management;
using System.Runtime.InteropServices;
using System.Security;
using System.Text.RegularExpressions;

namespace Revifox.Windows.Wmi;

/// <summary>
/// <see cref="IWmiQuery"/> over System.Management. Read-only by construction: only builds SELECT queries, never calls
/// InvokeMethod/Put. Not AOT-compatible (gate G3) — the watcher must never use it.
/// </summary>
public sealed partial class WmiQuery(TimeSpan? timeout = null) : IWmiQuery
{
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(10);

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$")]
    private static partial Regex Identifier();

    public IReadOnlyList<IReadOnlyDictionary<string, object?>> Select(string wmiNamespace, string className, IReadOnlyList<string> properties)
    {
        if (!Identifier().IsMatch(className) || properties.Count == 0 || properties.Any(p => !Identifier().IsMatch(p)))
            throw new ArgumentException("class and property names must be plain identifiers");

        var rows = new List<IReadOnlyDictionary<string, object?>>();
        try
        {
            var scope = new ManagementScope(wmiNamespace, new ConnectionOptions { Timeout = _timeout });
            var query = new ObjectQuery($"SELECT {string.Join(", ", properties)} FROM {className}");
            using var searcher = new ManagementObjectSearcher(scope, query, new System.Management.EnumerationOptions { Timeout = _timeout, ReturnImmediately = false });
            using var collection = searcher.Get();
            foreach (var item in collection)
            {
                using var obj = (ManagementBaseObject)item;
                var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var p in properties) row[p] = obj[p];
                rows.Add(row);
            }
        }
        catch (Exception e) when (Classify(e) is not null)
        {
            throw new WmiQueryException(Classify(e)!.Value, e.GetType().Name, e);
        }
        return rows;
    }

    /// <summary>Maps a System.Management failure to an explicit kind; null = not a WMI-availability failure (let it propagate).</summary>
    internal static WmiFailure? Classify(Exception e) => e switch
    {
        UnauthorizedAccessException or SecurityException => WmiFailure.AccessDenied,
        ManagementException m => Classify(m.ErrorCode),
        COMException c => c.HResult == unchecked((int)0x80070005) ? WmiFailure.AccessDenied : Classify((ManagementStatus)c.HResult),
        _ => null,
    };

    /// <summary>
    /// Access denied is its own kind; a missing or unsupported class/namespace/object is NotAvailable (absent; NotSupported is what a PC without the hardware may answer); every other WMI error (timeout, provider or transport
    /// failure, unknown codes) is ReadError because the data is unknown, not absent.
    /// </summary>
    internal static WmiFailure Classify(ManagementStatus status) => status switch
    {
        ManagementStatus.AccessDenied => WmiFailure.AccessDenied,
        ManagementStatus.InvalidClass or ManagementStatus.InvalidNamespace or ManagementStatus.NotFound or ManagementStatus.NotSupported => WmiFailure.NotAvailable,
        _ => WmiFailure.ReadError,
    };
}
