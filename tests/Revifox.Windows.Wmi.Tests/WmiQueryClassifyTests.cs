using System.Management;
using System.Runtime.InteropServices;
using System.Security;

namespace Revifox.Windows.Wmi.Tests;

public class WmiQueryClassifyTests
{
    [Theory]
    [InlineData(ManagementStatus.AccessDenied, WmiFailure.AccessDenied)]
    [InlineData(ManagementStatus.InvalidClass, WmiFailure.NotAvailable)]
    [InlineData(ManagementStatus.InvalidNamespace, WmiFailure.NotAvailable)]
    [InlineData(ManagementStatus.NotFound, WmiFailure.NotAvailable)]
    [InlineData(ManagementStatus.NotSupported, WmiFailure.NotAvailable)]
    [InlineData(ManagementStatus.Timedout, WmiFailure.ReadError)]
    [InlineData(ManagementStatus.ProviderFailure, WmiFailure.ReadError)]
    [InlineData(ManagementStatus.TransportFailure, WmiFailure.ReadError)]
    [InlineData(ManagementStatus.Failed, WmiFailure.ReadError)]
    public void Status_codes_map_to_kinds(ManagementStatus status, WmiFailure expected) =>
        Assert.Equal(expected, WmiQuery.Classify(status));

    [Fact]
    public void Exceptions_map_to_kinds_and_unrelated_ones_are_not_classified()
    {
        Assert.Equal(WmiFailure.AccessDenied, WmiQuery.Classify(new UnauthorizedAccessException()));
        Assert.Equal(WmiFailure.AccessDenied, WmiQuery.Classify(new SecurityException()));
        Assert.Equal(WmiFailure.AccessDenied, WmiQuery.Classify(new COMException("x", unchecked((int)0x80070005))));
        Assert.Equal(WmiFailure.NotAvailable, WmiQuery.Classify(new COMException("x", (int)ManagementStatus.InvalidClass)));
        Assert.Equal(WmiFailure.ReadError, WmiQuery.Classify(new COMException("x", unchecked((int)0x800706BA)))); // RPC server unavailable
        Assert.Equal(WmiFailure.ReadError, WmiQuery.Classify(new ManagementException("x"))); // no usable error code: unknown, not absent
        Assert.Null(WmiQuery.Classify(new ArgumentException("x")));
    }
}
