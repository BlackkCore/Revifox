namespace Revifox.Core.Tests;

public class ReaderResultTests
{
    [Fact]
    public void SourceStatus_NumericValuesArePinned_BecauseTheyAreStoredAsInt()
    {
        Assert.Equal(0, (int)SourceStatus.Ok);
        Assert.Equal(1, (int)SourceStatus.AccessDenied);
        Assert.Equal(2, (int)SourceStatus.LogMissing);
        Assert.Equal(3, (int)SourceStatus.NotAvailable);
        Assert.Equal(4, (int)SourceStatus.ReadError);
    }

    [Fact]
    public void ReadError_HasReadErrorStatusAndAcceptsAnEmptyValue()
    {
        IReadOnlyList<string> empty = [];
        var r = ReaderResult<IReadOnlyList<string>>.ReadError(empty);
        Assert.Equal(SourceStatus.ReadError, r.Status);
        Assert.Same(empty, r.Data);
    }

    [Fact]
    public void Ok_CarriesDataAndOkStatus()
    {
        var r = ReaderResult<int>.Ok(7);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(7, r.Data);
    }

    [Fact]
    public void Denied_HasAccessDeniedStatusAndDefaultData()
    {
        var r = ReaderResult<string?>.Denied();
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Null(r.Data);
    }

    [Fact]
    public void NotAvailable_HasNotAvailableStatusAndDefaultData()
    {
        var r = ReaderResult<long?>.NotAvailable();
        Assert.Equal(SourceStatus.NotAvailable, r.Status);
        Assert.Null(r.Data);
    }

    [Fact]
    public void NonOkHelpers_AcceptAnExplicitEmptyValue_SoListConsumersNeverSeeNull()
    {
        IReadOnlyList<string> empty = [];
        Assert.Same(empty, ReaderResult<IReadOnlyList<string>>.Denied(empty).Data);
        Assert.Same(empty, ReaderResult<IReadOnlyList<string>>.NotAvailable(empty).Data);
    }
}
