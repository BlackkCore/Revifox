namespace Revifox.Core.Optimization;

public enum PrivacyControlDisposition
{
    EligibleReversible,
    RequiresIrreversibleDataLossAcknowledgement,
    BlockedManagedPolicy,
    UnsupportedOsVersion,
    WrongAccountScope,
}

public sealed record PrivacyControlEvaluation(
    string SettingKey,
    PrivacyControlDisposition Disposition,
    bool HasIrreversibleDataLossSideEffect,
    string Reason,
    string? DisclosureText = null);

/// <summary>
/// privacy and AI control eligibility evaluator.
/// Enforces account scope, managed policy authority, Windows 11 build compatibility, and explicit
/// irreversible data-loss acknowledgement for Recall (disabling Recall deletes existing snapshots).
/// </summary>
public static class PrivacyAndAiControlEvaluator
{
    public const string RecallSettingKey = "ai.recall.disable-aidata-analysis";
    public const string CopilotSettingKey = "ai.copilot.turn-off-user";
    private const int MinWindows11RecallBuild = 26100;

    public static PrivacyControlEvaluation Evaluate(
        string settingKey,
        int osBuild,
        bool isCurrentUserHive,
        bool policyControlled,
        bool irreversibleDataLossAcknowledged = false)
    {
        if (string.IsNullOrWhiteSpace(settingKey))
            throw new ArgumentException("Setting key is required.", nameof(settingKey));

        if (!isCurrentUserHive)
        {
            return new(
                settingKey,
                PrivacyControlDisposition.WrongAccountScope,
                HasIrreversibleDataLossSideEffect: false,
                Reason: "Refused: per-user privacy/AI setting requires matching signed-in user hive.");
        }

        if (policyControlled)
        {
            return new(
                settingKey,
                PrivacyControlDisposition.BlockedManagedPolicy,
                HasIrreversibleDataLossSideEffect: false,
                Reason: "Blocked: setting is controlled by machine Group Policy / MDM and cannot be bypassed.");
        }

        if (string.Equals(settingKey, RecallSettingKey, StringComparison.Ordinal))
        {
            if (osBuild < MinWindows11RecallBuild)
            {
                return new(
                    settingKey,
                    PrivacyControlDisposition.UnsupportedOsVersion,
                    HasIrreversibleDataLossSideEffect: true,
                    Reason: $"Windows Recall controls require Windows 11 24H2+ (build >= {MinWindows11RecallBuild}); current build is {osBuild}.");
            }

            const string disclosure = "Disabling Windows Recall (DisableAIDataAnalysis) permanently deletes existing saved Recall snapshots. Undo restores the registry setting but cannot recover deleted snapshots.";
            if (!irreversibleDataLossAcknowledged)
            {
                return new(
                    settingKey,
                    PrivacyControlDisposition.RequiresIrreversibleDataLossAcknowledgement,
                    HasIrreversibleDataLossSideEffect: true,
                    Reason: "Blocked pending explicit user acknowledgement of irreversible Recall snapshot deletion.",
                    DisclosureText: disclosure);
            }

            return new(
                settingKey,
                PrivacyControlDisposition.EligibleReversible,
                HasIrreversibleDataLossSideEffect: true,
                Reason: "User acknowledged irreversible Recall snapshot deletion; registry value change is eligible with exact prior state capture.",
                DisclosureText: disclosure);
        }

        return new(
            settingKey,
            PrivacyControlDisposition.EligibleReversible,
            HasIrreversibleDataLossSideEffect: false,
            Reason: "User-scoped privacy/AI setting passed policy and scope checks with exact prior-state Undo.");
    }
}
