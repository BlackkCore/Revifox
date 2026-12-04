using System.Runtime.InteropServices;
using System.Windows.Interop;
using System.Windows.Media.Imaging;

namespace Revifox.M7SandboxLab;

// Screenshots of the guest desktop so the branding can be looked at the way a person sees it: the running app with its taskbar icon, and the Start menu entry.
internal static partial class Program
{
    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDc);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] private static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateCompatibleDC(IntPtr hDc);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateCompatibleBitmap(IntPtr hDc, int w, int h);
    [DllImport("gdi32.dll")] private static extern IntPtr SelectObject(IntPtr hDc, IntPtr obj);
    [DllImport("gdi32.dll")] private static extern bool BitBlt(IntPtr dest, int x, int y, int w, int h, IntPtr src, int sx, int sy, uint rop);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr obj);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(IntPtr hDc);

    private static void CaptureScreenPng(string fileName)
    {
        var w = GetSystemMetrics(0); var h = GetSystemMetrics(1);
        var screen = GetDC(IntPtr.Zero); var mem = CreateCompatibleDC(screen); var bmp = CreateCompatibleBitmap(screen, w, h);
        var old = SelectObject(mem, bmp);
        try
        {
            BitBlt(mem, 0, 0, w, h, screen, 0, 0, 0x00CC0020 /* SRCCOPY */);
            var src = Imaging.CreateBitmapSourceFromHBitmap(bmp, IntPtr.Zero, System.Windows.Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(src));
            using var fs = File.Create(Path.Combine(SandboxOutDir, fileName)); enc.Save(fs);
        }
        finally { SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem); ReleaseDC(IntPtr.Zero, screen); }
    }

    private static void PressKey(byte vk) { keybd_event(vk, 0, 0, UIntPtr.Zero); keybd_event(vk, 0, 2, UIntPtr.Zero); }

    /// <summary>Running app + taskbar, then the Start menu searched for the product name. Evidence only: a failure here never fails a check.</summary>
    private static void CaptureBrandShots()
    {
        try
        {
            Thread.Sleep(1500);
            CaptureScreenPng("brand-app-and-taskbar.png");
            PressKey(0x5B); // Windows key: opens Start
            Thread.Sleep(2500);
            foreach (var c in "revifox") PressKey((byte)char.ToUpperInvariant(c));
            Thread.Sleep(3500);
            CaptureScreenPng("brand-start-menu.png");
            PressKey(0x1B); // Esc closes Start
            Thread.Sleep(500);
            WriteLine("  brand screenshots saved: brand-app-and-taskbar.png, brand-start-menu.png");
        }
        catch (Exception ex) { WriteLine($"  brand screenshots skipped: {ex.GetType().Name}: {ex.Message}"); }
    }
}
