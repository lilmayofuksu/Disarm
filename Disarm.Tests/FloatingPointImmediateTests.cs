using Disarm.InternalDisassembly;

namespace Disarm.Tests;

public class FloatingPointImmediateTests
{
    /// <summary>
    /// Compares every immediate with the bits that VFPExpandImm in the ARM manual gives for a precision, whichever ptype is asked for.
    /// </summary>
    [Theory]
    [InlineData(5, 10)]
    [InlineData(8, 23)]
    [InlineData(11, 52)]
    public void MatchesExpandedBits(int exponentBits, int fractionBits)
    {
        for (var pType = 0U; pType < 4; pType++)
        {
            for (var imm8 = 0U; imm8 < 256; imm8++)
                Assert.Equal(ExpandImmediate(imm8, exponentBits, fractionBits), Arm64CommonUtils.DecodeFPImm(pType, imm8));
        }
    }

    private static double ExpandImmediate(ulong imm8, int exponentBits, int fractionBits)
    {
        var sign = imm8 >> 7;
        var bit6 = (imm8 >> 6) & 1;

        //NOT(imm8<6>), then imm8<6> repeated, then imm8<5:4>
        var repeated = bit6 == 0 ? 0 : (1UL << (exponentBits - 3)) - 1;
        var exponent = ((bit6 ^ 1) << (exponentBits - 1)) | (repeated << 2) | ((imm8 >> 4) & 0b11);
        var fraction = (imm8 & 0b1111) << (fractionBits - 4);
        var bits = (sign << (exponentBits + fractionBits)) | (exponent << fractionBits) | fraction;

        return exponentBits switch
        {
            5 => (double)BitConverter.UInt16BitsToHalf((ushort)bits),
            8 => BitConverter.UInt32BitsToSingle((uint)bits),
            _ => BitConverter.UInt64BitsToDouble(bits),
        };
    }
}
