#if REVIFOX_DEVELOPMENT_TRUST_LAB
using System.Text;
using System.Text.Json;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Windows.Security;

namespace Revifox.Engine.Host;

internal sealed class DevelopmentRecoveryInterruption(AdminDataDirectory directory, bool liveApply, TextWriter output) : IKillPoints
{
    internal const string ArmFile = "lab-interrupt-once.txt";

    internal static void RecordRecovery(AdminDataDirectory directory, RecoveryReport report, TextWriter diagnostic)
    {
        if (report.InterruptedBatches == 0) return;
        try
        {
            var destination = directory.GetFilePath("lab-recovery.json");
            var pending = directory.GetFilePath($"lab-recovery-{Guid.NewGuid():N}.tmp");
            try
            {
                using (var file = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    using var json = new Utf8JsonWriter(file);
                    WriteRecoveryObservation(json, report, DateTimeOffset.UtcNow);
                    json.Flush();
                    file.Flush(flushToDisk: true);
                }
                File.Move(pending, destination, overwrite: true);
            }
            finally { File.Delete(pending); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            diagnostic.WriteLine("development recovery observation could not be saved");
        }
    }

    internal static void WriteRecoveryObservation(Utf8JsonWriter json, RecoveryReport report, DateTimeOffset observedAt)
    {
        json.WriteStartObject();
        json.WriteString("evidenceScope", "DevelopmentLabOnly");
        json.WriteString("observedAtUtc", observedAt);
        json.WriteNumber("interruptedBatches", report.InterruptedBatches);
        json.WriteNumber("undetermined", report.Undetermined);
        json.WriteStartArray("transitions");
        foreach (var change in report.Changes)
        {
            json.WriteStartObject();
            json.WriteString("changeId", change.ChangeId);
            json.WriteString("from", change.From.ToString());
            json.WriteString("to", change.To.ToString());
            json.WriteEndObject();
        }
        json.WriteEndArray();
        json.WriteEndObject();
    }

    public void Reached(KillPoint point)
    {
        if (point.Phase != Phase.After) return;
        var stage = point.Step switch
        {
            Step.MarkApplying when liveApply => "apply-before-write",
            Step.MarkApplied when liveApply => "apply-after-write",
            Step.MarkUndoing => "undo-before-write",
            Step.UndoRestoreSucceeded => "undo-after-write",
            _ => null,
        };
        if (stage is null) return;

        try
        {
            var path = directory.GetFilePath(ArmFile);
            if (!File.Exists(path)) return;
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                if (!PreMainActivationGuard.TryGetFileIdentity(file.SafeFileHandle, out var identity, out _)
                    || identity.IsReparsePoint || !identity.HasSingleHardLink || file.Length is < 1 or > 64)
                    return;
                var bytes = new byte[(int)file.Length];
                file.ReadExactly(bytes);
                if (!string.Equals(Encoding.ASCII.GetString(bytes), stage, StringComparison.Ordinal)) return;
            }

            File.Move(path, directory.GetFilePath($"lab-interrupt-fired-{stage}.txt"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unconsumed arm file never authorizes an interruption.
            return;
        }

        try
        {
            output.WriteLine($"development interruption: {point}");
            output.Flush();
        }
        finally
        {
            Environment.Exit(86);
        }
    }
}
#endif
