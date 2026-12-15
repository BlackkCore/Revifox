using System.IO;
using System.Runtime.CompilerServices;
using Revifox.App.V1;

namespace Revifox.App.Tests;

/// <summary>Every live runtime built by a test uses a throwaway journal: tests never touch the real ProgramData history, and the production fail-closed folder check is not run by them.</summary>
internal static class TestJournalSeam
{
    [ModuleInitializer]
    internal static void Init() =>
        RevifoxRuntime.TestJournalPath = Path.Combine(Path.GetTempPath(), $"revifox-tests-journal-{Environment.ProcessId}.db");
}
