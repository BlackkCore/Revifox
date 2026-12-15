using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace Revifox.App.Screens;

/// <summary>
/// Resolves real recognizable application icons:
/// 1) Bundled high-resolution curated icons in <c>Assets/AppIcons/&lt;id&gt;.png</c>.
/// 2) Native Windows executable/icon extraction from installed Uninstall registry <c>DisplayIcon</c> entries.
/// Returns null only when no real icon is available so the UI shows a single consistent fallback icon.
/// </summary>
public static partial class AppIconResolver
{
    private static readonly ConcurrentDictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lazy<Dictionary<string, string>> InstalledIconMap = new(BuildInstalledIconMap);

    public static ImageSource? Resolve(string packageId, string displayName)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return null;
        return Cache.GetOrAdd(packageId, id => TryLoadBundledIcon(id) ?? TryLoadInstalledAppIcon(id, displayName));
    }

    /// <summary>
    /// Resolves the actual high-res AppX logo PNG from an installed package's <c>InstallLocation</c>
    /// (parsing <c>AppxManifest.xml</c> or scanning <c>Assets\*Logo*.png</c>), falling back to bundled/installed icons.
    /// </summary>
    public static ImageSource? ResolveAppxIcon(string? installLocation, string packagePattern, string displayName)
    {
        var key = $"appx:{packagePattern}:{installLocation}";
        return Cache.GetOrAdd(key, _ =>
            TryLoadAppxManifestLogo(installLocation)
            ?? TryLoadBundledIcon(packagePattern)
            ?? TryLoadInstalledAppIcon(packagePattern, displayName));
    }

    private static ImageSource? TryLoadAppxManifestLogo(string? installLocation)
    {
        if (string.IsNullOrWhiteSpace(installLocation) || !Directory.Exists(installLocation)) return null;
        try
        {
            var assetsDir = Path.Combine(installLocation, "Assets");
            if (Directory.Exists(assetsDir))
            {
                var candidates = Directory.EnumerateFiles(assetsDir, "*Logo*.png", SearchOption.TopDirectoryOnly)
                    .Where(f => !f.Contains("contrast", StringComparison.OrdinalIgnoreCase)
                             && !f.Contains("Splash", StringComparison.OrdinalIgnoreCase)
                             && !f.Contains("Wide", StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(f => f.Contains("Square44x44", StringComparison.OrdinalIgnoreCase) || f.Contains("AppList", StringComparison.OrdinalIgnoreCase))
                    .ThenByDescending(f => f.Contains("scale-200", StringComparison.OrdinalIgnoreCase) || f.Contains("targetsize-48", StringComparison.OrdinalIgnoreCase))
                    .ThenBy(f => f.Length)
                    .ToList();

                foreach (var file in candidates)
                {
                    var img = LoadImageFile(file);
                    if (img is not null) return img;
                }
            }
        }
        catch { }
        return null;
    }

    private static ImageSource? LoadImageFile(string path)
    {
        try
        {
            var bytes = File.ReadAllBytes(path);
            using var ms = new MemoryStream(bytes);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.DecodePixelWidth = 48;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch { return null; }
    }

    public static ImageSource? TryLoadBundledIcon(string packageId)
    {
        try
        {
            var uri = new Uri($"pack://application:,,,/Revifox.App;component/Assets/AppIcons/{packageId}.png", UriKind.Absolute);
            var info = Application.GetResourceStream(uri);
            if (info?.Stream is null) return null;
            using var stream = info.Stream;
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.DecodePixelWidth = 48;
            bmp.StreamSource = stream;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    public static ImageSource? TryLoadInstalledAppIcon(string packageId, string displayName)
    {
        try
        {
            var map = InstalledIconMap.Value;
            string? iconSpec = null;

            if (!string.IsNullOrWhiteSpace(displayName) && map.TryGetValue(NormalizeKey(displayName), out var byName))
                iconSpec = byName;
            else if (map.TryGetValue(NormalizeKey(packageId), out var byId))
                iconSpec = byId;
            else
            {
                var shortName = packageId.Contains('.') ? packageId[(packageId.LastIndexOf('.') + 1)..] : packageId;
                var normShort = NormalizeKey(shortName);
                if (normShort.Length >= 3)
                {
                    foreach (var kv in map)
                    {
                        if (kv.Key.Contains(normShort, StringComparison.Ordinal))
                        {
                            iconSpec = kv.Value;
                            break;
                        }
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(iconSpec)) return null;
            return ExtractFromIconSpec(iconSpec);
        }
        catch
        {
            return null;
        }
    }

    private static ImageSource? ExtractFromIconSpec(string rawSpec)
    {
        var spec = rawSpec.Trim();
        var iconIndex = 0;

        // Handle formats like `"C:\Path\app.exe",0` or `C:\Path\app.exe,-101`
        if (spec.StartsWith('"'))
        {
            var closeQuote = spec.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                var rest = spec[(closeQuote + 1)..].Trim().TrimStart(',');
                if (int.TryParse(rest, out var idx)) iconIndex = idx;
                spec = spec[1..closeQuote];
            }
        }
        else
        {
            var comma = spec.LastIndexOf(',');
            if (comma > 2 && int.TryParse(spec[(comma + 1)..].Trim(), out var idx))
            {
                iconIndex = idx;
                spec = spec[..comma].Trim();
            }
        }

        spec = Environment.ExpandEnvironmentVariables(spec).Trim().Trim('"');
        if (!File.Exists(spec)) return null;

        if (spec.EndsWith(".png", StringComparison.OrdinalIgnoreCase)
            || spec.EndsWith(".ico", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.DecodePixelWidth = 48;
                bmp.UriSource = new Uri(spec, UriKind.Absolute);
                bmp.EndInit();
                bmp.Freeze();
                return bmp;
            }
            catch { }
        }

        var large = new IntPtr[1];
        var small = new IntPtr[1];
        var extracted = ExtractIconExW(spec, iconIndex, large, small, 1);
        var hIcon = large[0] != IntPtr.Zero ? large[0] : small[0];
        if (extracted == 0 || hIcon == IntPtr.Zero) return null;

        try
        {
            var src = Imaging.CreateBitmapSourceFromHIcon(hIcon, Int32Rect.Empty, BitmapSizeOptions.FromWidthAndHeight(36, 36));
            src.Freeze();
            return src;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (large[0] != IntPtr.Zero) DestroyIcon(large[0]);
            if (small[0] != IntPtr.Zero && small[0] != large[0]) DestroyIcon(small[0]);
        }
    }

    private static Dictionary<string, string> BuildInstalledIconMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        (RegistryKey Hive, string SubKey)[] roots =
        [
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ];

        foreach (var (hive, subKey) in roots)
        {
            try
            {
                using var root = hive.OpenSubKey(subKey, false);
                if (root is null) continue;
                foreach (var name in root.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = root.OpenSubKey(name, false);
                        if (appKey is null) continue;
                        var displayName = appKey.GetValue("DisplayName") as string;
                        var displayIcon = appKey.GetValue("DisplayIcon") as string;
                        if (string.IsNullOrWhiteSpace(displayName) || string.IsNullOrWhiteSpace(displayIcon)) continue;
                        map.TryAdd(NormalizeKey(displayName), displayIcon);
                    }
                    catch { }
                }
            }
            catch { }
        }
        return map;
    }

    private static string NormalizeKey(string s) =>
        new(s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[] phiconLarge, IntPtr[] phiconSmall, uint nIcons);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(IntPtr hIcon);
}
