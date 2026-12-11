namespace Revifox.Core;

public static class BootTypeMapping
{
    // v0 assumption: only type 0 observed on the dev PC; map 1/2 only after they are observed
    public static BootType FromKernelBootType(int raw) => raw == 0 ? BootType.Cold : BootType.Unknown;
}
