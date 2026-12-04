using System.Runtime.InteropServices;

namespace Revifox.Probes;

/// <summary>
/// Blittable P/Invokes only (no marshalling stubs), exact spelling, System32 search path only (threat model T4: no DLL search-order surprises).
/// </summary>
internal static unsafe class Native
{
    [StructLayout(LayoutKind.Sequential)]
    public struct FileTime { public uint Low, High; public readonly long Ticks => ((long)High << 32) | Low; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Point { public int X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Msg { public nint Hwnd; public uint Message; public nuint WParam; public nint LParam; public uint Time; public Point Pt; public uint Private; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    public struct PaintStruct { public nint Hdc; public int Erase; public Rect Paint; public int Restore; public int IncUpdate; public fixed byte Reserved[32]; }

    [StructLayout(LayoutKind.Sequential)]
    public struct WndClassExW
    {
        public uint Size, Style;
        public delegate* unmanaged<nint, uint, nuint, nint, nint> WndProc;
        public int ClsExtra, WndExtra;
        public nint Instance, Icon, Cursor, Background;
        public char* MenuName;
        public char* ClassName;
        public nint IconSm;
    }

    public const uint WmPaint = 0x000F, WmTimer = 0x0113, WmDestroy = 0x0002;
    public const uint WsPopup = 0x80000000, WsExToolWindow = 0x80, WsExNoActivate = 0x08000000, WsExLayered = 0x80000, WsExTransparent = 0x20;
    public const uint LwaAlpha = 2;
    public const int SwShowNoActivate = 4;

    [DllImport("kernel32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int GetProcessTimes(nint process, out FileTime creation, out FileTime exit, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern void GetSystemTimePreciseAsFileTime(out FileTime time);

    [DllImport("kernel32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nint GetModuleHandleW(char* name);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nint DefWindowProcW(nint hwnd, uint msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern ushort RegisterClassExW(WndClassExW* wc);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int UnregisterClassW(char* className, nint instance);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nint CreateWindowExW(uint exStyle, char* className, char* title, uint style, int x, int y, int width, int height, nint parent, nint menu, nint instance, nint param);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int SetLayeredWindowAttributes(nint hwnd, uint colorKey, byte alpha, uint flags);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int ShowWindow(nint hwnd, int cmd);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int UpdateWindow(nint hwnd);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int DestroyWindow(nint hwnd);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int GetMessageW(Msg* msg, nint hwnd, uint min, uint max);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int DispatchMessageW(Msg* msg);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern void PostQuitMessage(int exitCode);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nuint SetTimer(nint hwnd, nuint id, uint elapseMs, nint proc);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern nint BeginPaint(nint hwnd, PaintStruct* ps);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int EndPaint(nint hwnd, PaintStruct* ps);

    [DllImport("user32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int FillRect(nint hdc, Rect* rect, nint brush);
}
