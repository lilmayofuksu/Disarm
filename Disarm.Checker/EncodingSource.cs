using System.Numerics;
using System.Runtime.Intrinsics.X86;

namespace Disarm.Checker;

/// <summary>
/// Hands out the encodings of groups in chunks: all of them, or a random sample when a pattern has more than a limit.
/// </summary>
internal static class EncodingSource
{
    public const int ChunkSize = 1 << 20;

    public static IEnumerable<Func<uint[]>> CreateChunks(IEnumerable<EncodingGroup> groups, long sampleSize, int seed)
    {
        foreach (var group in groups)
        {
            foreach (var pattern in group.Included)
            {
                var freeBits = ~pattern.Mask;
                var total = 1L << BitOperations.PopCount(freeBits);
                var isComplete = total <= sampleSize;
                var count = Math.Min(total, sampleSize);

                for (long start = 0; start < count; start += ChunkSize)
                {
                    var first = start;
                    var length = (int)Math.Min(ChunkSize, count - start);
                    yield return () =>
                    {
                        var random = new Random(unchecked(seed * 31 + (int)pattern.Value + (int)(first / ChunkSize) * 7919));
                        var words = new uint[length];
                        var used = 0;
                        for (var i = 0; i < length; i++)
                        {
                            var word = pattern.Value | (isComplete ? DepositBits((uint)(first + i), freeBits) : CreateRandomBits(random) & freeBits);
                            if (!group.Excluded.Any(excluded => excluded.Contains(word)))
                                words[used++] = word;
                        }

                        return words[..used];
                    };
                }
            }
        }
    }

    /// <summary>
    /// Clears or sets most bits in some of the words, which reaches rare encodings and register 31 far more often than even randomness.
    /// </summary>
    private static uint CreateRandomBits(Random random)
    {
        var word = (uint)random.NextInt64(1L << 32);
        return random.Next(5) switch
        {
            0 => word & (uint)random.NextInt64(1L << 32),
            1 => word | (uint)random.NextInt64(1L << 32),
            2 => word | 0x1Fu << random.Next(28),
            3 => word & ~(0x1Fu << random.Next(28)),
            _ => word,
        };
    }

    private static uint DepositBits(uint value, uint mask)
    {
        if (Bmi2.IsSupported)
            return Bmi2.ParallelBitDeposit(value, mask);

        var result = 0u;
        for (; mask != 0; mask &= mask - 1, value >>= 1)
        {
            if ((value & 1) != 0)
                result |= mask & (0 - mask);
        }

        return result;
    }
}
