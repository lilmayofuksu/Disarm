namespace Disarm.InternalDisassembly;

internal static class Arm64SmeOperandNames
{
    public static string? ResolveStreamingModeControl(long value) => value switch
    {
        0b01 => "sm",
        0b10 => "za",
        _ => null,
    };

    public static string? ResolveTileMask(long value) => null;
}
