using System.Security.AccessControl;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class ProtectedGameLeaseWitnessTests
{
    [Theory]
    [InlineData("O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)", true, true)]
    [InlineData("O:BAG:BAD:(A;;KA;;;SY)(A;;KA;;;BA)", true, false)]
    [InlineData("O:BUG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)", true, false)]
    [InlineData("O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", true, false)]
    [InlineData("O:BAG:BAD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", false, true)]
    [InlineData("O:BAG:BAD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KW;;;BU)", false, false)]
    [InlineData("O:BAG:SYD:PAI(A;CI;KA;;;CO)(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;CI;KR;;;AC)", false, true)]
    [InlineData("O:BAG:BAD:P(A;CI;KA;;;CO)(A;;KA;;;SY)(A;;KA;;;BA)", true, false)]
    public void Audits_registry_owner_and_mutation_rights(string sddl, bool witness, bool expected) =>
        Assert.Equal(expected, ProtectedGameLeaseWitness.IsProtected(new RawSecurityDescriptor(sddl), witness));
}
