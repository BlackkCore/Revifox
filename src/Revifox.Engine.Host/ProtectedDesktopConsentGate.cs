using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Host;

/// <summary>The screen is shown in ONE language: the one the person chose in the app. The labels are fixed constants of either language, so the unelevated app can only pick between two texts it cannot edit; every value is shown verbatim.</summary>
internal enum ConsentLanguage { English, Persian }

[SupportedOSPlatform("windows")]
internal sealed partial class ProtectedDesktopConsentGate(ConsentLanguage language = ConsentLanguage.English) : IProtectedConsentGate
{
    private const uint DesktopSwitch = 0x0100;
    private const uint DesktopDialogAccess = DesktopSwitch | 0x0087;

    public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
    {
        bool IsCurrent() => !ct.IsCancellationRequested && DateTimeOffset.UtcNow.ToUnixTimeSeconds() < plan.ExpiresAtUnix;
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        if (!IsCurrent()) return ProtectedConsentReceipt.Expire(plan, "The authorization window ended before the screen was shown.", DateTimeOffset.UtcNow);
        if (plan.Items.Count == 0 || !Environment.UserInteractive || process.SessionId <= 0
            || process.SessionId != plan.RequesterSessionId || identity.User?.Value != plan.ElevatedActorSid
            || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            LabTrace($"precondition refused: current={IsCurrent()} cancelled={ct.IsCancellationRequested} expiresIn={plan.ExpiresAtUnix - DateTimeOffset.UtcNow.ToUnixTimeSeconds()}s items={plan.Items.Count} interactive={Environment.UserInteractive} hostSession={process.SessionId} requesterSession={plan.RequesterSessionId} hostSid={identity.User?.Value} actorSid={plan.ElevatedActorSid} admin={new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)}");
            return ProtectedConsentReceipt.Failed(plan, "Protected confirmation is unavailable for this identity or session.", DateTimeOffset.UtcNow);
        }

        var outcome = ConsentOutcome.Unavailable;
        var thread = new Thread(() =>
        {
            try { outcome = ConfirmOnProtectedDesktop(plan, IsCurrent, language); }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ExternalException)
            {
                LabTrace("protected desktop failed: " + ex);
                outcome = ConsentOutcome.Unavailable;
            }
        });
        // Not STA: in the native host an STA thread owns a hidden OLE window, which makes SetThreadDesktop fail with ERROR_BUSY (170) and the screen never appears.
        thread.Start();
        thread.Join();
        var now = DateTimeOffset.UtcNow;
        LabTrace($"dialog result outcome={outcome} current={IsCurrent()}");
        return outcome switch
        {
            ConsentOutcome.Approved when IsCurrent() => ProtectedConsentReceipt.Approve(plan, now),
            ConsentOutcome.Approved or ConsentOutcome.Expired => ProtectedConsentReceipt.Expire(plan, "Protected approval expired before it was decided.", now),
            ConsentOutcome.Denied => ProtectedConsentReceipt.Deny(plan, "Protected approval was declined.", now),
            _ => ProtectedConsentReceipt.Failed(plan, "The protected confirmation screen could not be shown.", now),
        };
    }

    // Unavailable also covers a desktop that could not be restored: whatever the person pressed, nothing is approved.
    private static ConsentOutcome ConfirmOnProtectedDesktop(AuthorizedPlanV1 plan, Func<bool> isCurrent, ConsentLanguage language)
    {
        var original = OpenInputDesktop(0, false, DesktopDialogAccess);
        if (original == 0) { LabTrace("OpenInputDesktop failed, error " + Marshal.GetLastWin32Error()); return ConsentOutcome.Unavailable; }
        nint descriptor = 0;
        nint desktop = 0;
        var switched = false;
        var restored = false;
        var outcome = ConsentOutcome.Unavailable;
        try
        {
            // Only elevated administrators and SYSTEM can access this desktop. The mandatory label
            // also prevents lower-integrity processes from reading, writing or executing its objects.
            if (!ConvertSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)", 1, out descriptor, out _))
            { LabTrace("security descriptor failed"); return ConsentOutcome.Unavailable; }
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            desktop = CreateDesktop("Revifox-" + Guid.NewGuid().ToString("N"), 0, 0, 0, DesktopDialogAccess, ref attributes);
            if (desktop == 0 || !SetThreadDesktop(desktop)) { LabTrace($"desktop setup failed: created={desktop != 0} error={Marshal.GetLastWin32Error()}"); return ConsentOutcome.Unavailable; }
            if (!isCurrent()) return ConsentOutcome.Expired;

            // Do not display a confirmation window on the caller's desktop if the switch fails.
            switched = SwitchDesktop(desktop);
            if (!switched) { LabTrace("SwitchDesktop failed, error " + Marshal.GetLastWin32Error()); return ConsentOutcome.Unavailable; }
            outcome = ProtectedConsentDialog.Show(DescribePlan(plan, language), isCurrent, language);
        }
        finally
        {
            if (switched) restored = SwitchDesktop(original);
            if (desktop != 0)
            {
                _ = SetThreadDesktop(original);
                _ = CloseDesktop(desktop);
            }
            if (descriptor != 0) _ = LocalFree(descriptor);
            _ = CloseDesktop(original);
        }
        return restored ? outcome : ConsentOutcome.Unavailable;
    }

    // Development lab only: why a protected confirmation did not show. Compiled out of every other build.
    [Conditional("REVIFOX_DEVELOPMENT_TRUST_LAB")]
    private static void LabTrace(string message)
    {
        try { File.AppendAllText(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Revifox", "engine", "consent-trace.log"), $"{DateTimeOffset.Now:O} {message}{Environment.NewLine}"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // Labels are constants of the chosen language, so the unelevated app cannot influence what this screen says. Values are shown verbatim.
    internal static string DescribePlan(AuthorizedPlanV1 plan, ConsentLanguage language = ConsentLanguage.English)
    {
        var fa = language == ConsentLanguage.Persian;
        // Every technical value sits in its own bidi-isolated field, so right-to-left text never reorders it or its neighbours; control and bidi characters
        // inside a value are shown as visible <U+XXXX> markers. This is the screen text only: the canonical plan and its digest are untouched.
        var details = new StringBuilder()
            .AppendLine(fa ? Persian(plan.ActionKind) : English(plan.ActionKind))
            .AppendLine($"{(fa ? "درخواست‌کننده" : "Requester")}: {Field(plan.RequesterSid)}")
            .AppendLine($"{(fa ? "حساب هدف" : "Target account")}: {Field(plan.TargetAccountSid)}")
            .AppendLine($"{(fa ? "حساب دارای دسترسی مدیر" : "Elevated actor")}: {Field(plan.ElevatedActorSid)}")
            .AppendLine($"{(fa ? "شناسهٔ تراکنش" : "Transaction")}: {Field(plan.TransactionId)}")
            .AppendLine();
        foreach (var item in plan.Items)
        {
            details.AppendLine($"{(fa ? "عملیات" : "Change")}: {OperationName(item.ActionSummary, fa)}")
                .AppendLine($"{(fa ? "شناسهٔ فنی" : "Technical identifier")}: {Field(item.ActionSummary)}")
                .Append(TargetLines(item, fa))
                .AppendLine($"{(fa ? "مقدار فعلی" : "Current")}: {Field(item.BeforeState)}")
                .AppendLine($"{(fa ? "مقدار جدید" : "Planned")}: {Field(item.AfterState)}")
                .AppendLine(fa
                    ? $"بازگردانی: {Persian(item.Reversibility)} · نیاز به ری‌استارت: {(item.RequiresReboot ? "بله" : "خیر")}"
                    : $"Recovery: {English(item.Reversibility)} · Restart required: {(item.RequiresReboot ? "Yes" : "No")}")
                .AppendLine();
        }
        return details.ToString();
    }

    /// <summary>Display only: C0/C1 controls, line and paragraph separators and every bidirectional control become a visible marker. Nothing is removed silently.</summary>
    internal static string Escape(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        StringBuilder? sb = null;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var hidden = c < 0x20 || c is >= (char)0x7F and <= (char)0x9F || c is '\u200E' or '\u200F' or '\u061C' or '\u2028' or '\u2029' or '\uFEFF'
                || c is >= '\u202A' and <= '\u202E' || c is >= '\u2066' and <= '\u2069';
            if (hidden) sb ??= new StringBuilder(value, 0, i, value.Length + 16);
            if (hidden) sb!.Append("<U+").Append(((int)c).ToString("X4", System.Globalization.CultureInfo.InvariantCulture)).Append('>');
            else sb?.Append(c);
        }
        return sb?.ToString() ?? value;
    }

    // A left-to-right mark on both sides keeps an identifier's own order inside the mirrored (Persian) dialog. The edit control draws the newer
    // isolate characters (U+2066/U+2069) as visible boxes; these marks draw nothing.
    private static string Field(string? value) => "‎" + Escape(value) + "‎";

    private static string TargetLines(AuthorizedPlanItem item, bool fa)
    {
        // A per-app GPU target carries the executable's facts in English (see DescribeTarget); Persian shows them as labelled fields.
        if (fa && GpuTarget().Match(item.TargetKey) is { Success: true } gpu)
        {
            var signer = gpu.Groups["publisher"].Success ? Field(gpu.Groups["publisher"].Value) : "بدون امضا";
            return $"هدف: {Field(gpu.Groups["id"].Value)} · {Field(item.TargetAccountSid)}{Environment.NewLine}"
                + $"فایل برنامه: {Field(gpu.Groups["path"].Value)}{Environment.NewLine}"
                + $"امضاکننده: {signer}{Environment.NewLine}"
                + $"SHA-256: {Field(gpu.Groups["sha"].Value)}{Environment.NewLine}";
        }
        return $"{(fa ? "هدف" : "Target")}: {Field(item.TargetKey)} · {Field(item.TargetAccountSid)}{Environment.NewLine}";
    }

    [GeneratedRegex(@"^(?<id>\S+) \((?<path>.+), (?:not signed|signed by (?<publisher>.*)), SHA-256 (?<sha>[0-9A-Fa-f]+)\)$", RegexOptions.Singleline)]
    private static partial Regex GpuTarget();

    /// <summary>What kind of change this is, from the canonical operation text; the identifier itself is shown separately and unchanged.</summary>
    private static string OperationName(string operationText, bool fa)
    {
        var (english, persian) = operationText.Split('|')[0] switch
        {
            "SetRegistryValue" => ("a Windows setting", "تنظیم Windows"),
            "SetServiceStartType" => ("how a service starts", "شیوهٔ راه‌اندازی یک سرویس"),
            "DisableScheduledTask" => ("turn off a scheduled task", "خاموش کردن یک وظیفهٔ زمان‌بندی‌شده"),
            "DisableStartupEntry" => ("turn off a startup program", "خاموش کردن یک برنامهٔ راه‌اندازی"),
            "SetPowerSetting" => ("a power setting", "تنظیم برق"),
            "SetNetworkDns" => ("DNS servers of a network adapter", "سرورهای DNS یک کارت شبکه"),
            "SetWindowsOptionalFeature" => ("a Windows optional feature", "یک ویژگی اختیاری Windows"),
            "SetPerAppGpuPreference" => ("which graphics processor an app uses", "پردازندهٔ گرافیکی یک برنامه"),
            "RemoveAppPackage" => ("remove an app", "حذف یک برنامه"),
            "RemoveProvisionedPackage" => ("remove an app for future accounts", "حذف یک برنامه برای حساب‌های آینده"),
            "UninstallMsiProduct" => ("uninstall a program", "حذف نصب یک برنامه"),
            "CleanRegenerableLocation" => ("clean a folder that rebuilds itself", "پاک‌سازی پوشه‌ای که دوباره ساخته می‌شود"),
            _ => ("an operation without a plain name", "عملیاتی بدون نام ساده"),
        };
        return fa ? persian : english;
    }

    private static string English(AuthorizedPlanActionKind kind) => kind switch
    {
        AuthorizedPlanActionKind.ApplyBatch => "Apply changes",
        AuthorizedPlanActionKind.UndoChange => "Undo one change",
        AuthorizedPlanActionKind.RevertAll => "Undo all changes",
        AuthorizedPlanActionKind.UndoRun => "Undo the changes of one optimization run",
        AuthorizedPlanActionKind.KeepCurrent => "Keep the current setting; the ability to undo is lost",
        _ => "Unknown action",
    };

    private static string English(Reversibility reversibility) => reversibility switch
    {
        Reversibility.Reversible => "can be undone",
        Reversibility.PartlyReversible => "can only partly be undone",
        Reversibility.NotReversible => "cannot be undone",
        _ => "unknown",
    };

    private static string Persian(AuthorizedPlanActionKind kind) => kind switch
    {
        AuthorizedPlanActionKind.ApplyBatch => "اعمال تغییرات",
        AuthorizedPlanActionKind.UndoChange => "بازگرداندن یک تغییر",
        AuthorizedPlanActionKind.RevertAll => "بازگرداندن همهٔ تغییرات",
        AuthorizedPlanActionKind.UndoRun => "بازگرداندن تغییرات یک نوبت بهینه‌سازی",
        AuthorizedPlanActionKind.KeepCurrent => "نگه داشتن وضعیت فعلی؛ امکان بازگردانی از دست می‌رود",
        _ => "نامشخص",
    };

    private static string Persian(Reversibility reversibility) => reversibility switch
    {
        Reversibility.Reversible => "قابل بازگردانی است",
        Reversibility.PartlyReversible => "فقط تا حدی قابل بازگردانی است",
        Reversibility.NotReversible => "قابل بازگردانی نیست",
        _ => "نامشخص",
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint Descriptor;
        public int InheritHandle;
    }

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSecurityDescriptor(string sddl, uint revision, out nint descriptor, out uint size);

    [DllImport("user32.dll", EntryPoint = "CreateDesktopW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern nint CreateDesktop(string name, nint device, nint mode, uint flags, uint access, ref SecurityAttributes attributes);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint OpenInputDesktop(uint flags, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint access);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadDesktop(nint desktop);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SwitchDesktop(nint desktop);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseDesktop(nint desktop);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint memory);
}
