using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Revifox.Probes;

/// <summary>
/// A tiny popup window created without activation (no focus change, no taskbar button): time from just before CreateWindow until its first paint is finished.
/// Measured on the dev PC: a window fully OFF-screen never receives WM_PAINT (the visible region is empty), so the window sits at 0,0 but is fully transparent
/// (layered, alpha 0) and click-through: invisible to the user, yet it paints like any window.
/// A hard timer ends the message loop if no paint ever arrives, so the probe cannot hang.
/// </summary>
internal static unsafe class WindowProbe
{
    public const uint TimeoutMs = 5000;
    private const nuint TimerId = 1;
    private static long s_firstPaintDone; // 0 = not yet; Stopwatch timestamp after EndPaint
    private static bool s_timedOut;

    /// <summary>Fixed code of the last failure (register, create or no paint), used for the exit line.</summary>
    public static string Failure { get; private set; } = "window";

    [UnmanagedCallersOnly]
    private static nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        switch (msg)
        {
            case Native.WmPaint:
                Native.PaintStruct ps;
                var hdc = Native.BeginPaint(hwnd, &ps);
                if (hdc != 0)
                {
                    var rect = ps.Paint;
                    Native.FillRect(hdc, &rect, 6); // COLOR_WINDOW + 1 system brush
                }
                Native.EndPaint(hwnd, &ps);
                if (s_firstPaintDone == 0)
                {
                    s_firstPaintDone = Stopwatch.GetTimestamp();
                    Native.PostQuitMessage(0);
                }
                return 0;
            case Native.WmTimer:
                s_timedOut = true;
                Native.PostQuitMessage(1);
                return 0;
            default:
                return Native.DefWindowProcW(hwnd, msg, wParam, lParam);
        }
    }

    public static double? Measure()
    {
        s_firstPaintDone = 0;
        s_timedOut = false;
        var instance = Native.GetModuleHandleW(null);
        fixed (char* className = "RevifoxProbeWindow")
        fixed (char* title = "Revifox probe")
        {
            var wc = new Native.WndClassExW
            {
                Size = (uint)sizeof(Native.WndClassExW),
                WndProc = &WndProc,
                Instance = instance,
                ClassName = className,
            };
            if (Native.RegisterClassExW(&wc) == 0) { Failure = "window-register"; return null; }
            try
            {
                var start = Stopwatch.GetTimestamp();
                var hwnd = Native.CreateWindowExW(Native.WsExToolWindow | Native.WsExNoActivate | Native.WsExLayered | Native.WsExTransparent, className, title, Native.WsPopup, 0, 0, 200, 200, 0, 0, instance, 0);
                if (hwnd == 0) { Failure = "window-create"; return null; }
                try
                {
                    Native.SetLayeredWindowAttributes(hwnd, 0, 0, Native.LwaAlpha); // fully transparent, click-through
                    Native.ShowWindow(hwnd, Native.SwShowNoActivate);
                    Native.UpdateWindow(hwnd);
                    Native.SetTimer(hwnd, TimerId, TimeoutMs, 0);
                    Native.Msg msg;
                    while (Native.GetMessageW(&msg, 0, 0, 0) > 0) Native.DispatchMessageW(&msg);
                    Failure = "window-no-paint";
                    return s_timedOut || s_firstPaintDone == 0 ? null : Stopwatch.GetElapsedTime(start, s_firstPaintDone).TotalMilliseconds;
                }
                finally { Native.DestroyWindow(hwnd); }
            }
            finally { Native.UnregisterClassW(className, instance); }
        }
    }
}
