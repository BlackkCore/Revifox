using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>A fresh temp directory standing in for the admin-only directory. Tests only; nothing here is production code.</summary>
internal sealed class TempDataDirectory : IEngineDataDirectory, IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "revifox-engine-test-" + Guid.NewGuid().ToString("N"));

    public string GetFilePath(string fileName)
    {
        Directory.CreateDirectory(Root);
        return Path.Combine(Root, fileName);
    }

    public string JournalPath => GetFilePath(ChangeJournal.FileName);

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); }
        catch (IOException) { /* best effort: the OS temp cleaner gets it */ }
        catch (UnauthorizedAccessException) { }
    }
}

/// <summary>Raw SQLite access for tests: reads what is durably on disk and tampers with the file like an attacker with write access.</summary>
internal static class Raw
{
    public static SqliteConnection Open(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        c.Open();
        return c;
    }

    public static object? Scalar(string path, string sql)
    {
        using var c = Open(path);
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    public static void Exec(string path, string sql)
    {
        using var c = Open(path);
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    /// <summary>The durably committed latest state of a change, or null when no row exists.</summary>
    public static ChangeState? StateOf(string path, string changeId)
    {
        using var c = Open(path);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT state FROM changes WHERE change_id=@c";
        cmd.Parameters.AddWithValue("@c", changeId);
        return cmd.ExecuteScalar() is string s ? Enum.Parse<ChangeState>(s) : null;
    }
}

internal sealed class ScriptedKill(Action<KillPoint> onReached) : IKillPoints
{
    public void Reached(KillPoint point) => onReached(point);
}

/// <summary>Fake, anonymous operations used across the tests.</summary>
internal static class Ops
{
    public static EngineTargetId Id(string v) => new(v);
    public static SetServiceStartType Svc(string name = "foo-svc", ServiceStartType t = ServiceStartType.Disabled) => new() { Service = Id(name), StartType = t };
    public static DisableStartupEntry Startup(string id = "foo-helper", EnabledState s = EnabledState.Disabled) => new() { Entry = Id(id), State = s };
    public static DisableScheduledTask Task(string id = "foo-task", EnabledState s = EnabledState.Disabled) => new() { Task = Id(id), State = s };
    public static SetRegistryValue Reg(string key = "visual-effects.transparency", uint v = 0) => new() { Setting = Id(key), Value = v };
    public static RemoveAppPackage Pkg(string id = "Contoso.Bloat_1a2b") => new() { Package = Id(id) };
    public static CleanRegenerableLocation Clean(RegenerableLocation l = RegenerableLocation.ThumbnailCache) => new() { Location = l };
    public static SetPowerSetting Power(PowerSettingKey k = PowerSettingKey.DisplayTimeoutSeconds, PowerSource s = PowerSource.Dc, uint v = 300) => new() { Setting = k, Source = s, Value = v };

    public static ChangeSpec Spec(Operation op, string entry = "entry-a", Reversibility r = Reversibility.Reversible) => new(entry, 0, op, r);

    /// <summary>All seven kinds with their journal-relevant parameters, for theories.</summary>
    public static IEnumerable<Operation> AllKinds() =>
        [Reg(), Svc(), Task(), Startup(), Pkg(), Clean(), Power()];
}
