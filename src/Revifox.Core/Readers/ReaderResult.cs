namespace Revifox.Core;

/// <summary>
/// What every reader returns: data or an explicit status, never a silent empty result.
/// <see cref="Data"/> is only meaningful when <see cref="Status"/> is <see cref="SourceStatus.Ok"/>; for any other status it is
/// default (or the empty value passed to <see cref="Denied"/>/<see cref="NotAvailable"/>), so consumers must check <see cref="Status"/> first.
/// </summary>
public sealed record ReaderResult<T>(SourceStatus Status, T Data)
{
    public static ReaderResult<T> Ok(T data) => new(SourceStatus.Ok, data);

    /// <param name="empty">Optional empty value for collection results so callers never see null.</param>
    public static ReaderResult<T> Denied(T empty = default!) => new(SourceStatus.AccessDenied, empty);

    /// <param name="empty">Optional empty value for collection results so callers never see null.</param>
    public static ReaderResult<T> NotAvailable(T empty = default!) => new(SourceStatus.NotAvailable, empty);

    /// <param name="empty">Optional empty value for collection results so callers never see null.</param>
    public static ReaderResult<T> ReadError(T empty = default!) => new(SourceStatus.ReadError, empty);
}
