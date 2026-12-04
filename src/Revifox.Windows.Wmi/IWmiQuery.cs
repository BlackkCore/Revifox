namespace Revifox.Windows.Wmi;

/// <summary>Read-only WMI seam: SELECT of named properties from one class. Rows are property bags (null for missing/null properties).</summary>
public interface IWmiQuery
{
    /// <exception cref="WmiQueryException">Access denied, class/namespace missing, or a read failure (timeout, provider or transport error).</exception>
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Select(string wmiNamespace, string className, IReadOnlyList<string> properties);
}

/// <summary>AccessDenied; NotAvailable = the class/namespace does not exist (ABSENT); ReadError = timeout, provider or transport failure (data UNKNOWN, not absent).</summary>
public enum WmiFailure { AccessDenied, NotAvailable, ReadError }

internal static class WmiFailureExtensions
{
    public static SourceStatus ToStatus(this WmiFailure failure) => failure switch
    {
        WmiFailure.AccessDenied => SourceStatus.AccessDenied,
        WmiFailure.ReadError => SourceStatus.ReadError,
        _ => SourceStatus.NotAvailable,
    };
}

public sealed class WmiQueryException(WmiFailure kind, string message, Exception? inner = null) : Exception(message, inner)
{
    public WmiFailure Kind { get; } = kind;
}
