using Revifox.Core;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class PerAppGpuPreferenceStoreTests
{
    [Fact]
    public void Gpu_preference_preserves_other_properties_and_requires_readback()
    {
        const string exe = @"C:\Games\Sample\game.exe";
        var raw = "GpuPreference=1;AutoHDREnable=1;";
        var write = false;
        var store = new WindowsPerAppGpuPreferenceStore(true, _ => raw, (_, next) => { if (write) raw = next; }, _ => { });
        var original = store.Probe(exe);
        Assert.False(store.SetPreference(exe, WindowsGpuPreference.HighPerformance, original.Fingerprint).Succeeded);
        write = true;
        Assert.True(store.SetPreference(exe, WindowsGpuPreference.HighPerformance, original.Fingerprint).Succeeded);
        Assert.Equal("GpuPreference=2;AutoHDREnable=1;", raw);
        Assert.True(store.Restore(exe, original, store.Probe(exe).Fingerprint).Succeeded);
        Assert.Equal(original.RawValue, raw);
    }
    [Fact]
    public void T_GAME_01C_per_app_gpu_preference_roundtrips_absence_preserves_external_edit_and_refuses_other_user()
    {
        var backing = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var store = new WindowsPerAppGpuPreferenceStore(
            callerIsEngineUser: true,
            readRaw: p => backing.TryGetValue(p, out var v) ? v : null,
            writeRaw: (p, v) => backing[p] = v,
            deleteRaw: p => backing.Remove(p));

        const string exe = @"C:\Games\Sample\game.exe";
        var before = store.Probe(exe);
        Assert.False(before.Exists);

        var set = store.SetPreference(exe, WindowsGpuPreference.HighPerformance, before.Fingerprint);
        Assert.True(set.Succeeded);
        Assert.Equal("GpuPreference=2;", backing[exe]);

        var afterApply = store.Probe(exe);
        Assert.Equal(WindowsGpuPreference.HighPerformance, afterApply.ParsedPreference);

        // External edit blocks Restore with ConflictDetected.
        backing[exe] = "GpuPreference=1;";
        var conflict = store.Restore(exe, before, afterApply.Fingerprint);
        Assert.False(conflict.Succeeded);
        Assert.True(conflict.ConflictDetected);
        Assert.Equal("GpuPreference=1;", backing[exe]);

        // Matching fingerprint deletes back to exact absence.
        backing[exe] = "GpuPreference=2;";
        var restored = store.Restore(exe, before, afterApply.Fingerprint);
        Assert.True(restored.Succeeded);
        Assert.False(backing.ContainsKey(exe));

        // Wrong-account HKCU refusal
        var wrongUser = new WindowsPerAppGpuPreferenceStore(callerIsEngineUser: false);
        Assert.False(wrongUser.SetPreference(exe, WindowsGpuPreference.HighPerformance, "absent").Succeeded);
    }
}
