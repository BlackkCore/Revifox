namespace Revifox.Engine;

/// <summary>
/// "The admin-only directory" (under ProgramData, writable only by SYSTEM and Administrators). The engine reaches
/// the journal file only through this; production wiring (ACLs, ProgramData) is, tests hand in a temp directory.
/// </summary>
public interface IEngineDataDirectory
{
    /// <summary>Full path of a file (plain name, no separators) inside the directory; the directory exists after this returns.</summary>
    string GetFilePath(string fileName);
}

/// <summary>Where in a change's life a kill point sits.</summary>
public enum Step
{
    Plan, DetectOriginal, RecordOriginal, MarkApplying, Apply, MarkApplied, Verify, MarkVerified,
    MarkNotApplied, MarkConflict, MarkVerifyFailed, DetectForRollback, Undo, DetectAfterUndo, MarkRolledBack,
    RecoveryDetect, RecoveryVerify, RecoveryWrite,
    UndoDetect, MarkUndoing, UndoRestore, UndoDetectAfter, UndoWrite,
    UndoRestoreSucceeded,
}

/// <summary>Before / After wrap every durable write and every adapter call; Mid exists for writes only (inside the SQLite transaction, before COMMIT).</summary>
public enum Phase { Before, Mid, After }

public readonly record struct KillPoint(int Change, Step Step, Phase Phase)
{
    public override string ToString() => $"change {Change}: {Step}/{Phase}";
}

/// <summary>Test seam: the runner and Recovery announce every boundary; a harness may throw <see cref="SimulatedCrash"/> (or mutate the world) there.</summary>
public interface IKillPoints
{
    void Reached(KillPoint point);
}

public sealed class NoKillPoints : IKillPoints
{
    public static NoKillPoints Instance { get; } = new();
    public void Reached(KillPoint point) { }
}

/// <summary>"The process died here." Never caught by the engine: it must propagate out of the runner and Recovery.</summary>
public sealed class SimulatedCrash(KillPoint point) : Exception($"Simulated crash at {point}")
{
    public KillPoint Point { get; } = point;
}
