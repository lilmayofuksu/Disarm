using System.Collections;

namespace Disarm.InternalDisassembly;

/// <summary>
/// Helper functions common to various arm64 instructions.
/// The BitArray stuff in this class is Big-Endian - bit 0 is the most significant (leftmost) bit.
/// </summary>
internal static class Arm64CommonUtils
{
    public const int LOG2_TAG_GRANULE = 4;
    public const int TAG_GRANULE = 1 << LOG2_TAG_GRANULE;
    
    /// <summary>
    /// Extends the given bit array to the given length by continuously adding the leftmost bit to the left until the length is reached. 
    /// </summary>
    private static BitArray SignExtend(BitArray value, int size)
    {
        var result = new BitArray(size);

        //Get top bit of value
        var topBit = value[0];

        var startOffset = size - value.Length;
        //Copy bottom n bits of value to result
        for (var i = startOffset; i < size; i++)
        {
            result[i] = value[i - startOffset];
        }

        //Populate remaining bits with top bit
        for (var i = 0; i < startOffset; i++)
        {
            result[i] = topBit;
        }

        return result;
    }

    private static BitArray Replicate(BitArray original, int desiredLength)
    {
        if (desiredLength % original.Length != 0)
            throw new("Desired length is not a multiple of the original length");

        var result = new BitArray(desiredLength);

        for (var i = 0; i < desiredLength; i += original.Length)
        {
            for (var j = 0; j < original.Length; j++)
            {
                result[i + j] = original[j];
            }
        }

        return result;
    }

    private static long BitsToLong(BitArray bits)
    {
        var result = 0L;
        for (var i = 0; i < bits.Count; i++)
        {
            if (bits[i])
            {
                result |= 1L << (bits.Count - 1 - i); //Bit shifting in c# sucks so we have to recalculate this for each i instead of just shifting it right per iteration
            }
        }

        return result;
    }

    private static ulong RotateRight(ulong original, int numBits, int shift)
    {
        var m = shift % numBits;

        var right = original >> m;
        var left = original << (numBits - m);

        var mask = numBits == 64 ? ulong.MaxValue : (1UL << numBits) - 1;
        return (right | left) & mask;
    }

    private static BitArray LongToBits(long value, int numBits)
    {
        var bits = new BitArray(numBits);
        var mask = 1UL << (numBits - 1); //unsigned, a signed mask starting at bit 63 would smear on shift
        for (var i = 0; i < numBits; i++)
        {
            var isBitSet = ((ulong)value & mask) != 0;
            mask >>= 1;
            bits[i] = isBitSet;
        }

        return bits;
    }

    public static int HighestSetBit(long value, int numBits)
    {
        return HighestSetBit(LongToBits(value, numBits));
    } 
    
    private static int HighestSetBit(BitArray bits)
    {
        for (var i = 0; i < bits.Length; i++)
        {
            if (bits.Get(i))
            {
                //Big endian -> little endian, then 0-indexed
                return (bits.Length - i) - 1;
            }
        }

        return 0;
    }

    public static long SignExtend(long original, int originalSizeBits, int newSizeBits)
    {
        var originalBits = LongToBits(original, originalSizeBits);
        var extendedBits = SignExtend(originalBits, newSizeBits);

        return BitsToLong(extendedBits);
    }

    public static int CorrectSignBit(uint original, int originalSizeBits)
    {
        var topBitMask = 1 << (originalSizeBits - 1);

        //Get top bit of value
        var topBit = (original & topBitMask) != 0;

        if (!topBit)
            return (int)original;

        //Negative - get remainder, and flip all bits, then subtract from -1
        //This means all bits set => -1 - 0 = -1
        //All bits clear (except sign bit) => -1 - ((2^originalSizeBits)-1) = -(2^originalSizeBits)
        var remainder = (int)original & (topBitMask - 1);

        return -1 - (~remainder & (topBitMask - 1));
    }

    public static ulong ApplyShift(ulong original, Arm64ShiftType type, int numBits, int amount)
    {
        return type switch
        {
            Arm64ShiftType.LSL => original << amount,
            Arm64ShiftType.LSR => original >> amount,
            Arm64ShiftType.ASR => (uint)((int)original >> amount),
            Arm64ShiftType.ROR => RotateRight(original, numBits, amount),
            _ => throw new ArgumentException("Unknown shift type")
        };
    }

    public static (long, long) DecodeBitMasks(bool nFlag, int desiredSize, byte imms, byte immr, bool immediate)
    {
        //imms and immr are actually 6 bits not 8.

        var combined = (short)((nFlag ? 1 << 6 : 0) | (~imms & 0b11_1111));
        var bits = LongToBits(combined, 12);
        var len = HighestSetBit(bits);

        if (len < 1)
            throw new Arm64UndefinedInstructionException("DecodeBitMasks: highestBit < 1");

        if ((1 << len) > desiredSize)
            throw new Arm64UndefinedInstructionException("DecodeBitMasks: (1 << highestBit) > desiredSize");

        var levels = (1 << len) - 1;

        if (immediate && (imms & levels) == levels)
            throw new Arm64UndefinedInstructionException("DecodeBitMasks: imms & levels == levels not allowed in immediate mode");

        var s = imms & levels;
        var r = immr & levels;
        var diff = s - r;
        var esize = 1 << len;

        var d = diff & ((1 << len) - 1); //UInt(diff<len-1:0>)
        var wElem = s == 63 ? -1L : (1L << (s + 1)) - 1;
        var tElem = d == 63 ? -1L : (1L << (d + 1)) - 1;

        var wMask = Replicate(LongToBits((long)RotateRight((ulong)wElem, esize, r), esize), desiredSize);
        var tMask = Replicate(LongToBits(tElem, esize), desiredSize);

        return (BitsToLong(wMask), BitsToLong(tMask));
    }

    public static double DecodeFPImm(uint pType, uint imm8)
    {
        //pType: 00 = 32-bit, 01 = 64-bit, 10 = 16-bit

        var n = pType switch
        {
            0b00 => 32,
            0b01 => 64,
            0b10 => 16,
            _ => throw new("Invalid pType")
        };

        var e = pType switch
        {
            0b00 => 8,
            0b01 => 11,
            0b10 => 5,
            _ => throw new("Invalid pType")
        };

        var f = n - e - 1;
        var signBit = imm8.TestBit(7);
        var exp = (imm8.TestBit(6) ? 0UL : 1UL);
        exp <<= e - 1;
        //Repeat bit 6 (e - 3) times
        var bit = imm8 >> 6 & 1;
        for (var i = 0; i < e - 3; i++)
        {
            exp |= bit << (e - 2 - i);
        }

        //Finally add bits 5 and 4
        exp |= (imm8 & 0b0011_0000U) >> 4;

        var frac = imm8 & 0b0000_1111U;
        frac <<= f - 4; //Append f - 4 0s

        var resultBits = (signBit ? 1UL : 0UL) << (n - 1);
        resultBits |= (ulong)exp << f;
        resultBits |= frac;

        var bytes = BitConverter.GetBytes(resultBits);

        return n switch
        {
            16 => ToFloat16(bytes),
            32 => BitConverter.ToSingle(bytes, 0),
            64 => BitConverter.ToDouble(bytes, 0),
            _ => throw new("Impossible")
        };
    }

    private static double ToFloat16(byte[] bytes)
    {
        //TODO Validate - ARM apparently might have a non-standard fp16 format
#if NET6_0
        return (double)BitConverter.ToHalf(bytes);
#else
        var sign = bytes[0] >> 7;
        var exp = (bytes[0] >> 3) & 0b1111;
        var frac = (bytes[0] & 0b111) << 8 | bytes[1];

        if (exp == 0b1111)
        {
            if (frac == 0)
            {
                return sign == 1 ? double.NegativeInfinity : double.PositiveInfinity;
            }

            return double.NaN;
        }

        if (exp == 0)
        {
            if (frac == 0)
            {
                return sign == 1 ? -0.0 : 0.0;
            }

            //Denormalized
            var tmp = frac * Math.Pow(2, -14);
            return sign == 1 ? -tmp : tmp;
        }

        //Normalized
        var result = (1 + frac * Math.Pow(2, -10)) * Math.Pow(2, exp - 15);
        return sign == 1 ? -result : result;
#endif
    }
}