namespace Revifox.Core;

/// <summary>
/// Supplies the Windows degradation events (<see cref="DegradationInfo"/>) that <see cref="Attribution.Attribute"/> needs for a Confirmed label.
/// Implementations return data or an explicit status (the source log is admin-only: a standard user must get AccessDenied, never a silent empty list).
/// </summary>
public interface IDegradationSource
{
    ReaderResult<IReadOnlyList<DegradationInfo>> Read();
}
