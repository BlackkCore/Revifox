using Revifox.Engine.Host;
using Xunit;

namespace Revifox.Security.Tests;

public sealed class DevelopmentRecoveryInterruptionBuildTests
{
    [Fact]
    public void Standard_release_excludes_the_development_interruption_hook() =>
        Assert.Null(typeof(EngineHostRunner).Assembly.GetType("Revifox.Engine.Host.DevelopmentRecoveryInterruption"));
}
