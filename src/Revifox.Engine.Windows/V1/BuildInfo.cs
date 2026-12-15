using System.Reflection;

namespace Revifox.Engine.Windows.V1;

/// <summary>The version this build was compiled as (from the project's Version property), so nothing hard-codes it.</summary>
public static class BuildInfo
{
    public static string Version { get; } = typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";
}
