namespace Disarm.InternalDisassembly;

/// <summary>
/// Helper functions common to various arm64 instructions.
/// </summary>
internal static class Arm64CommonUtils
{
    public const int LOG2_TAG_GRANULE = 4;
    public const int TAG_GRANULE = 1 << LOG2_TAG_GRANULE;

    /// <summary>
    /// Finds the highest bit that is set in the lowest <paramref name="numBits"/> bits, or 0 when none is.
    /// </summary>
    public static int HighestSetBit(long value, int numBits)
    {
        for (var bit = numBits - 1; bit > 0; bit--)
        {
            if ((value >> bit & 1) != 0)
                return bit;
        }

        return 0;
    }

    public static long SignExtend(long original, int originalSizeBits, int newSizeBits)
    {
        var extended = original << (64 - originalSizeBits) >> (64 - originalSizeBits);
        return newSizeBits == 64 ? extended : extended & ((1L << newSizeBits) - 1);
    }

    public static int CorrectSignBit(uint original, int originalSizeBits) => (int)(original << (32 - originalSizeBits)) >> (32 - originalSizeBits);

    /// <summary>
    /// Decodes the bit mask that logical instructions have as their immediate: a run of ones, rotated right and repeated over the whole register.
    /// </summary>
    /// <param name="encodedMask">The 13 bits of N:immr:imms</param>
    /// <param name="registerSize">The size of the result, 32 or 64 bits</param>
    /// <param name="mask">The decoded mask</param>
    /// <returns>False when the mask isn't allocated</returns>
    public static bool TryDecodeBitMask(uint encodedMask, int registerSize, out ulong mask)
    {
        mask = 0;

        var n = encodedMask.TestBit(12);
        var immr = (int)encodedMask.GetBits(6, 6);
        var imms = (int)encodedMask.GetBits(0, 6);

        if (n && registerSize != 64)
            return false;

        //N is set for elements of 64 bits. Otherwise the leading ones of imms give the size: 0xxxxx is 32, 10xxxx is 16, down to 11110x for 2.
        var elementSize = 64;
        if (!n)
        {
            elementSize = 32;
            while (elementSize > 1 && (imms & elementSize) != 0)
                elementSize >>= 1;
        }

        //An element can't be all ones, which leaves nothing for a size of 1
        var oneCount = (imms & (elementSize - 1)) + 1;
        if (oneCount == elementSize)
            return false;

        mask = (1UL << oneCount) - 1;

        var rotation = immr & (elementSize - 1);
        if (rotation != 0)
            mask = (mask >> rotation | mask << (elementSize - rotation)) & (ulong.MaxValue >> (64 - elementSize));

        for (var size = elementSize; size < registerSize; size *= 2)
            mask |= mask << size;

        return true;
    }

    public static double DecodeFPImm(uint pType, uint imm8)
    {
        var fraction = 16 + imm8.GetBits(0, 4);
        var exponent = (int)(imm8.GetBits(4, 3) ^ 0b100);
        var magnitude = (fraction << exponent) / 128.0;

        return imm8.TestBit(7) ? -magnitude : magnitude;
    }
}
