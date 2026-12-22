namespace Disarm.InternalDisassembly;

internal static class Arm64SveOperandNames
{
    /// <summary>
    /// The value is the 5-bit pattern field. Patterns 14 to 28 aren't allocated and select no elements.
    /// </summary>
    public static string? ResolvePredicatePattern(long value) => value switch
    {
        0b00000 => "pow2",
        0b00001 => "vl1",
        0b00010 => "vl2",
        0b00011 => "vl3",
        0b00100 => "vl4",
        0b00101 => "vl5",
        0b00110 => "vl6",
        0b00111 => "vl7",
        0b01000 => "vl8",
        0b01001 => "vl16",
        0b01010 => "vl32",
        0b01011 => "vl64",
        0b01100 => "vl128",
        0b01101 => "vl256",
        0b11101 => "mul4",
        0b11110 => "mul3",
        0b11111 => "all",
        _ => null,
    };

    /// <summary>
    /// The value is the multiplier itself (2 or 4), not the bit that encodes it.
    /// </summary>
    public static string? ResolveVectorLengthMultiplier(long value) => value switch
    {
        2 => "vlx2",
        4 => "vlx4",
        _ => null,
    };
}
