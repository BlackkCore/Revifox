using System.Runtime.CompilerServices;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

internal static class TestProcessEnvironment
{
    // `dotnet test` and CI runners set DOTNET_ROOT and friends on the test host. The host under test rightly refuses to start with them,
    // so drop them here; the guard itself is tested with explicit environment dictionaries.
    [ModuleInitializer]
    internal static void RemoveRunnerVariables()
    {
        foreach (var name in PreMainActivationGuard.ForbiddenActivationVariables) Environment.SetEnvironmentVariable(name, null);
    }
}
