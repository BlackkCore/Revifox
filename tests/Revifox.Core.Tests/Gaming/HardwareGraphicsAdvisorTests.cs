using Revifox.Core;

namespace Revifox.Core.Tests.Gaming;

public sealed class HardwareGraphicsAdvisorTests
{
    private static GpuAdapterInfo IntelIgpu => new("gpu-i", "fp:intel-igpu", "8086", "A7A0", "Intel Iris Xe Graphics", 128L << 20, "31.0.101.5522", false, TriStateCapability.Supported, EvidenceQuality.Measured, "CIM");
    private static GpuAdapterInfo NvidiaDgpu => new("gpu-d", "fp:nvidia-dgpu", "10DE", "2860", "NVIDIA GeForce RTX 4070 Laptop GPU", 8L << 30, "32.0.15.6603", false, TriStateCapability.Supported, EvidenceQuality.Measured, "CIM");
    private static GpuAdapterInfo AmdDgpu => new("gpu-a", "fp:amd-dgpu", "1002", "744C", "AMD Radeon RX 7900 XTX", 24L << 30, "32.0.12019.1028", false, TriStateCapability.Supported, EvidenceQuality.Measured, "CIM");

    [Fact]
    public void T_GAME_01C_classifies_Intel_AMD_NVIDIA_hybrid_topology_respects_battery_and_separates_requested_from_effective()
    {
        var classified = HardwareGraphicsAdvisor.ClassifyAdapters([IntelIgpu, NvidiaDgpu, AmdDgpu]);
        Assert.Equal((GpuVendor.Intel, GpuRole.Integrated), (classified[0].Vendor, classified[0].Role));
        Assert.Equal((GpuVendor.Nvidia, GpuRole.Dedicated), (classified[1].Vendor, classified[1].Role));
        Assert.Equal((GpuVendor.Amd, GpuRole.Dedicated), (classified[2].Vendor, classified[2].Role));

        // Hybrid laptop on AC: requested HighPerformance while effective adapter is still iGPU -> PreferenceMatchesEffectiveAdapter == false
        var onAc = HardwareGraphicsAdvisor.EvaluateForGame(
            "fp:game", [IntelIgpu, NvidiaDgpu], new PowerState(OnAc: true, 100, false, "Balanced"), osBuild: 26100,
            requestedPreference: WindowsGpuPreference.HighPerformance,
            effectiveRenderingAdapterFingerprint: IntelIgpu.AdapterFingerprint,
            isLegacyDx9OrDx11Title: true);

        Assert.True(onAc.IsHybridSystem);
        Assert.True(onAc.EligibleForPerAppGpuPreference);
        Assert.False(onAc.PreferenceMatchesEffectiveAdapter);
        Assert.True(onAc.EligibleForGameSpecificFsoReview);
        Assert.False(onAc.HagsPhysicallyVerified);
        Assert.Contains("does not prove a performance gain", onAc.PerformanceClaimNotice, StringComparison.OrdinalIgnoreCase);

        // Same hybrid laptop on battery (DC): per-app HighPerformance withheld
        var onDc = HardwareGraphicsAdvisor.EvaluateForGame(
            "fp:game", [IntelIgpu, NvidiaDgpu], new PowerState(OnAc: false, 60, false, "Balanced"), osBuild: 26100,
            requestedPreference: WindowsGpuPreference.HighPerformance,
            effectiveRenderingAdapterFingerprint: NvidiaDgpu.AdapterFingerprint);

        Assert.True(onDc.OnBatteryPower);
        Assert.False(onDc.EligibleForPerAppGpuPreference);
        Assert.True(onDc.PreferenceMatchesEffectiveAdapter);
    }
}
