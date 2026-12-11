using System.Security.Cryptography;
using System.Text;
using Revifox.Core;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class DataFolderTests
{
    [Fact]
    public void Machine_and_user_data_live_in_Revifox_folders()
    {
        var machine = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Revifox");
        var user = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox");

        Assert.Equal(Path.Combine(machine, "engine"), AppPaths.DefaultEngineDataDirectory);
        Assert.Equal(Path.Combine(machine, "measurements", "measurements.db"), AppPaths.DefaultMeasurementsDbPath);
        Assert.Equal(Path.Combine(user, "user-state.db"), AppPaths.DefaultUserStateDbPath);
    }

    [Fact]
    public void The_journal_key_is_protected_with_the_Revifox_purpose()
    {
        var root = Directory.CreateTempSubdirectory("journal-key-").FullName;
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            File.WriteAllBytes(Path.Combine(root, "journal.key"),
                AdminDataDirectory.ProtectMachineBytes(key, Encoding.UTF8.GetBytes("Revifox.ChangeJournal.MacKey.v1")));

            Assert.Equal(key, new AdminDataDirectory(root, enforceAdminAcl: false).GetOrCreateJournalMacKey());
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
