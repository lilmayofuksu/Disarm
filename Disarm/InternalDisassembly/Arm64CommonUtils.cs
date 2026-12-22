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

    /// <summary>
    /// Expands the immediate value used in Advanced SIMD instructions to the 64 bits that every half of the vector gets.
    /// </summary>
    /// <param name="op">The op flag from the instruction</param>
    /// <param name="cmode">The 4-bit cmode field from the instruction</param>
    /// <param name="imm">The 8-bit immediate value as encoded in the instruction as a:b:c:d:e:f:g:h</param>
    public static ulong AdvancedSimdExpandImmediate(bool op, byte cmode, byte imm)
    {
        var lowBit = (cmode & 1) != 0;

        switch (cmode >> 1)
        {
            case 0b000 or 0b001 or 0b010 or 0b011:
                //One of the bytes of each word
                return RepeatWord((ulong)imm << (cmode >> 1) * 8);
            case 0b100 or 0b101:
                //One of the bytes of each halfword
                return RepeatWord((ulong)(imm | imm << 16) << (cmode >> 1 & 1) * 8);
            case 0b110:
                //One of the middle bytes of each word, with ones below it
                return RepeatWord(lowBit ? (ulong)imm << 16 | 0xFFFF : (ulong)imm << 8 | 0xFF);
            case 0b111 when !lowBit && !op:
                //Every byte
                return imm * 0x0101_0101_0101_0101UL;
            case 0b111 when !lowBit:
            {
                //Every bit stands for a whole byte
                var result = 0UL;
                for (var i = 0; i < 8; i++)
                {
                    if ((imm >> i & 1) != 0)
                        result |= 0xFFUL << i * 8;
                }

                return result;
            }
            case 0b111 when !op:
                //A single precision number: a:NOT(b):bbbbb:cdefgh, followed by 19 zeroes
                return RepeatWord((imm & 0x80UL) << 24 | (ulong)((imm & 0x40) != 0 ? 0b01_1111 : 0b10_0000) << 25 | (imm & 0x3FUL) << 19);
            default:
                //A double precision number: a:NOT(b):bbbbbbbb:cdefgh, followed by 48 zeroes
                return (imm & 0x80UL) << 56 | (ulong)((imm & 0x40) != 0 ? 0b0_1111_1111 : 0b1_0000_0000) << 54 | (imm & 0x3FUL) << 48;
        }
    }

    private static ulong RepeatWord(ulong word) => word | word << 32;

    /// <summary>
    /// Expands an 8-bit floating point immediate.
    /// </summary>
    /// <param name="pType">The precision, which makes no difference to the value: each of them can hold all of these exactly</param>
    /// <param name="imm8">The immediate as encoded in the instruction</param>
    public static double DecodeFPImm(uint pType, uint imm8)
    {
        //A sign, an exponent from -3 to 4 stored with its top bit inverted, and 4 bits of fraction below an implied one
        var fraction = 16 + imm8.GetBits(0, 4);
        var exponentPlus3 = (int)(imm8.GetBits(4, 3) ^ 0b100);
        var magnitude = (fraction << exponentPlus3) / 128.0;
        return imm8.TestBit(7) ? -magnitude : magnitude;
    }
}
