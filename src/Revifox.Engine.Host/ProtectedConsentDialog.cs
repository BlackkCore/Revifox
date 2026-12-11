using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Revifox.Engine.Host;

[SupportedOSPlatform("windows")]
internal static class ProtectedConsentDialog
{
    private const int Cancel = 2;
    private const int Approve = 6;
    private const int Details = 101;
    private const int DialogUser = 16; // DWLP_USER on the supported 64-bit Windows architectures.
    private static readonly DialogProcedure Procedure = OnMessage;

    internal static ConsentOutcome Show(string text, Func<bool> isCurrent, ConsentLanguage language = ConsentLanguage.English)
    {
        var instance = NativeHostLoader.GetModuleHandle(null);
        if (instance == 0) return ConsentOutcome.Unavailable;
        // The text is already display-safe (control and bidi characters escaped by DescribePlan); only the canonical plan, never this text, is signed or compared.
        var model = new DialogState(text, isCurrent);
        var state = GCHandle.Alloc(model);
        var template = GCHandle.Alloc(BuildTemplate(language), GCHandleType.Pinned);
        try
        {
            var result = DialogBox(instance, template.AddrOfPinnedObject(), 0, Procedure, GCHandle.ToIntPtr(state));
            if (model.Failed || result == -1) return ConsentOutcome.Unavailable;
            if (result == Approve) return isCurrent() ? ConsentOutcome.Approved : ConsentOutcome.Expired;
            return model.Expired || !isCurrent() ? ConsentOutcome.Expired : ConsentOutcome.Denied;
        }
        finally { template.Free(); state.Free(); }
    }

    private static nint OnMessage(nint dialog, uint message, nuint wParam, nint lParam)
    {
        try
        {
            if (message == 0x0110) // WM_INITDIALOG
            {
                _ = SetWindowLongPtr(dialog, DialogUser, lParam);
                var input = (DialogState)GCHandle.FromIntPtr(lParam).Target!;
                if (!SetDlgItemText(dialog, Details, input.Text) || SetTimer(dialog, 1, 200, 0) == 0) { input.Failed = true; _ = EndDialog(dialog, Cancel); }
                else if (!input.IsCurrent()) { input.Expired = true; _ = EndDialog(dialog, Cancel); }
                return 1;
            }
            var handle = GetWindowLongPtr(dialog, DialogUser);
            if (handle == 0) return 0;
            var state = (DialogState)GCHandle.FromIntPtr(handle).Target!;
            if (message == 0x0010 || !state.IsCurrent()) // WM_CLOSE or authorization deadline
            {
                if (message != 0x0010) state.Expired = true;
                _ = EndDialog(dialog, Cancel);
                return 1;
            }
            if (message == 0x0111 && wParam is Approve or Cancel) // WM_COMMAND, button click or keyboard dialog command
            {
                _ = EndDialog(dialog, (nint)wParam);
                return 1;
            }
        }
        catch { if (GetWindowLongPtr(dialog, DialogUser) is var h and not 0 && GCHandle.FromIntPtr(h).Target is DialogState failed) failed.Failed = true; _ = EndDialog(dialog, Cancel); return 1; }
        return 0;
    }

    private static byte[] BuildTemplate(ConsentLanguage language)
    {
        var fa = language == ConsentLanguage.Persian;
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, Encoding.Unicode);
        // DLGTEMPLATE: centered modal dialog, system menu, caption, Segoe UI.
        writer.Write(0x80C808C0u);
        writer.Write(fa ? 0x00400000u : 0u); // WS_EX_LAYOUTRTL: Persian is mirrored and read right to left.
        writer.Write((ushort)3);
        Rect(0, 0, 354, 212);
        writer.Write(0u); // Default menu and dialog class.
#if REVIFOX_DEVELOPMENT_TRUST_LAB
        String(fa ? "آزمایشگاه توسعهٔ Revifox · تأیید محافظت‌شده" : "Revifox development lab · Protected approval");
#else
        String(fa ? "Revifox · تأیید محافظت‌شده" : "Revifox · Protected approval");
#endif
        writer.Write((ushort)9);
        String("Segoe UI");
        Control(0x50010001u, 278, 187, 64, 15, Cancel, 0x0080, fa ? "انصراف" : "Cancel");
        Control(0x50A11844u, 12, 12, 330, 165, Details, 0x0081, ""); // Read-only, multiline, vertical scrolling.
        Control(0x50010000u, 137, 187, 135, 15, Approve, 0x0080, fa ? "تأیید این تغییرها" : "Approve these changes");
        return buffer.ToArray();

        void Rect(short x, short y, short width, short height)
        {
            writer.Write(x); writer.Write(y); writer.Write(width); writer.Write(height);
        }
        void String(string value) => writer.Write(Encoding.Unicode.GetBytes(value + '\0'));
        void Control(uint style, short x, short y, short w, short h, ushort id, ushort type, string text)
        {
            while ((buffer.Position & 3) != 0) writer.Write((byte)0);
            writer.Write(style);
            writer.Write(0u);
            Rect(x, y, w, h);
            writer.Write(id);
            writer.Write(ushort.MaxValue);
            writer.Write(type);
            String(text);
            writer.Write((ushort)0);
        }
    }

    private sealed class DialogState(string text, Func<bool> isCurrent)
    {
        public string Text { get; } = text;
        public Func<bool> IsCurrent { get; } = isCurrent;
        public bool Expired { get; set; }
        public bool Failed { get; set; }
    }
    private delegate nint DialogProcedure(nint dialog, uint message, nuint wParam, nint lParam);

    [DllImport("user32.dll", EntryPoint = "DialogBoxIndirectParamW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint DialogBox(nint instance, nint template, nint owner, DialogProcedure callback, nint parameter);
    [DllImport("user32.dll", EntryPoint = "SetDlgItemTextW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDlgItemText(nint dialog, int id, string text);
    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SetWindowLongPtr(nint dialog, int index, nint value);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetWindowLongPtr(nint dialog, int index);
    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nuint SetTimer(nint dialog, nuint id, uint milliseconds, nint callback);
    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EndDialog(nint dialog, nint result);
}
