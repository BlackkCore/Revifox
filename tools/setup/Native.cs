using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Revifox.Setup;

/// <summary>The few Windows calls the setup window and shortcuts need.</summary>
internal static unsafe partial class Native
{
    public const int Shield = 0xFFFC, Information = 0xFFFD, Error = 0xFFFE;

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetDefaultDllDirectories(uint flags);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial ushort GetUserDefaultUILanguage();

    [LibraryImport("user32.dll", EntryPoint = "SendMessageW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SendMessage(nint window, uint message, nint wParam, nint lParam);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint reserved, uint apartment);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoCreateInstance(in Guid clsid, nint outer, uint context, in Guid iid, out nint instance);

    public static void CreateShortcut(string link, string target)
    {
        _ = CoInitializeEx(0, 0);
        Marshal.ThrowExceptionForHR(CoCreateInstance(new Guid("00021401-0000-0000-C000-000000000046"), 0, 1,
            new Guid("000214F9-0000-0000-C000-000000000046"), out var shell));
        nint file = 0;
        try
        {
            // IShellLinkW: SetPath is slot 20, SetWorkingDirectory slot 9. IPersistFile: Save is slot 6.
            fixed (char* path = target)
                Marshal.ThrowExceptionForHR(((delegate* unmanaged<nint, char*, int>)Slot(shell, 20))(shell, path));
            fixed (char* folder = Path.GetDirectoryName(target))
                Marshal.ThrowExceptionForHR(((delegate* unmanaged<nint, char*, int>)Slot(shell, 9))(shell, folder));
            Marshal.ThrowExceptionForHR(Marshal.QueryInterface(shell, new Guid("0000010b-0000-0000-C000-000000000046"), out file));
            fixed (char* name = link)
                Marshal.ThrowExceptionForHR(((delegate* unmanaged<nint, char*, int, int>)Slot(file, 6))(file, name, 1));
        }
        finally
        {
            if (file != 0) Marshal.Release(file);
            Marshal.Release(shell);
        }
    }

    private static void* Slot(nint instance, int index) => (*(void***)instance)[index];

    // commctrl.h declares both structures with 1-byte packing.
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct TaskDialogButton
    {
        public int Id;
        public char* Text;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct TaskDialogConfig
    {
        public uint Size;
        public nint Parent, Instance;
        public uint Flags, CommonButtons;
        public char* Title;
        public nint Icon;
        public char* Heading, Content;
        public uint ButtonCount;
        public TaskDialogButton* Buttons;
        public int DefaultButton;
        public uint RadioCount;
        public nint Radios;
        public int DefaultRadio;
        public char* CheckBox, Expanded, ExpandedLabel, CollapsedLabel;
        public nint FooterIcon;
        public char* Footer;
        public delegate* unmanaged<nint, uint, nint, nint, nint, int> Callback;
        public nint CallbackData;
        public uint Width;
    }

    [DllImport("comctl32.dll")]
    private static extern int TaskDialogIndirect(TaskDialogConfig* config, int* button, int* radio, int* checkedBox);

    private static Task? _work;

    /// <summary>One task dialog. With <paramref name="work"/> it shows a moving bar and no usable button, and closes itself when the work ends.</summary>
    public static (int Button, bool Checked) Show(bool rightToLeft, string title, string heading, string content, int icon,
        (int Id, string Text)[] buttons, string? checkBox = null, Task? work = null)
    {
        _work = work;
        var strings = new List<nint>();
        char* Text(string? value)
        {
            if (value is null) return null;
            var copy = Marshal.StringToHGlobalUni(value);
            strings.Add(copy);
            return (char*)copy;
        }
        try
        {
            var list = stackalloc TaskDialogButton[Math.Max(1, buttons.Length)];
            for (var i = 0; i < buttons.Length; i++) list[i] = new TaskDialogButton { Id = buttons[i].Id, Text = Text(buttons[i].Text) };
            var config = new TaskDialogConfig
            {
                Size = (uint)sizeof(TaskDialogConfig),
                // Escape and the close button cancel; while work runs, nothing does. The bar is a marquee driven by the dialog's timer.
                Flags = (work is null ? 0x8u : 0x400u | 0x800u) | (rightToLeft ? 0x2000u : 0u),
                CommonButtons = work is null ? 0u : 0x8u,
                Title = Text(title),
                Icon = icon,
                Heading = Text(heading),
                Content = Text(content),
                ButtonCount = (uint)buttons.Length,
                Buttons = list,
                DefaultButton = buttons.Length > 0 ? buttons[0].Id : 0,
                CheckBox = Text(checkBox),
                Callback = &OnEvent,
            };
            int button, ticked;
            Marshal.ThrowExceptionForHR(TaskDialogIndirect(&config, &button, null, &ticked));
            return (button, ticked != 0);
        }
        finally { strings.ForEach(Marshal.FreeHGlobal); }
    }

    [UnmanagedCallersOnly]
    private static int OnEvent(nint window, uint message, nint wParam, nint lParam, nint data)
    {
        const uint created = 0, clicked = 2, timer = 4, clickButton = 0x466, setMarquee = 0x46B, enableButton = 0x46F;
        const int cancel = 2;
        if (_work is null) return 0;
        if (message == created)
        {
            SendMessage(window, setMarquee, 1, 0);
            SendMessage(window, enableButton, cancel, 0);
        }
        else if (message == timer && _work.IsCompleted) SendMessage(window, clickButton, cancel, 0);
        else if (message == clicked && !_work.IsCompleted) return 1;   // S_FALSE: stay open
        return 0;
    }
}
