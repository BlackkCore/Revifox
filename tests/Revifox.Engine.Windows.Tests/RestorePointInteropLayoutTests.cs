using System.Runtime.InteropServices;
using Revifox.Engine.Windows;
using Xunit;

namespace Revifox.Engine.Windows.Tests;

// SRRestorePtAPI.h wraps RESTOREPOINTINFOW / STATEMGRSTATUS in #pragma pack(1); a default-packed STATEMGRSTATUS
// reads llSequenceNumber at offset 8 instead of 4, so the created point's sequence number came back wrong.
public sealed class RestorePointInteropLayoutTests
{
    [Fact]
    public void StateMgrStatus_matches_native_pack1_layout()
    {
        Assert.Equal(12, Marshal.SizeOf<WindowsRestorePointBackend.StateMgrStatus>());
        Assert.Equal(4, (int)Marshal.OffsetOf<WindowsRestorePointBackend.StateMgrStatus>(nameof(WindowsRestorePointBackend.StateMgrStatus.SequenceNumber)));
    }

    [Fact]
    public void RestorePointInfoW_matches_native_layout()
    {
        Assert.Equal(4 + 4 + 8 + 256 * 2, Marshal.SizeOf<WindowsRestorePointBackend.RestorePointInfo>());
        Assert.Equal(8, (int)Marshal.OffsetOf<WindowsRestorePointBackend.RestorePointInfo>(nameof(WindowsRestorePointBackend.RestorePointInfo.SequenceNumber)));
        Assert.Equal(16, (int)Marshal.OffsetOf<WindowsRestorePointBackend.RestorePointInfo>(nameof(WindowsRestorePointBackend.RestorePointInfo.Description)));
    }
}
