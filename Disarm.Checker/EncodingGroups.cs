namespace Disarm.Checker;

/// <summary>
/// A set of encodings that have the same bits under a mask.
/// </summary>
internal readonly record struct EncodingPattern(uint Mask, uint Value)
{
    public bool Contains(uint word) => (word & Mask) == Value;
}

internal sealed record EncodingGroup(string Name, EncodingPattern[] Included, EncodingPattern[] Excluded);

/// <summary>
/// The encoding space, split the way the decoders are. Together the groups cover every encoding exactly once.
/// </summary>
internal static class EncodingGroups
{
    private static readonly EncodingPattern StructureLoads = new(0xBE000000, 0x0C000000);
    private static readonly EncodingPattern VectorCopy = new(0x9FE08400, 0x0E000400);

    public static readonly EncodingGroup[] All =
    {
        new("reserved", new EncodingPattern[] { new(0x9E000000, 0x00000000), new(0x1E000000, 0x02000000), new(0x1E000000, 0x06000000) }, Array.Empty<EncodingPattern>()),
        Create("data-processing", new(0x1C000000, 0x10000000), new(0x0E000000, 0x0A000000)),
        Create("system", new EncodingPattern(0x1C000000, 0x14000000)),
        new("loads", new EncodingPattern[] { new(0x0A000000, 0x08000000) }, new[] { StructureLoads }),
        Create("structure-loads", StructureLoads),
        Create("floating-point", new EncodingPattern(0x5E000000, 0x1E000000)),
        Create("simd-scalar", new EncodingPattern(0xDE000000, 0x5E000000)),
        new("simd-arithmetic", new EncodingPattern[]
        {
            new(0x9F000400, 0x0F000000),
            new(0x9F200400, 0x0E200400),
            new(0x9F200C00, 0x0E200000),
            new(0x9F200400, 0x0E000400),
        }, new[] { VectorCopy }),
        Create("simd-other", new(0x9F000400, 0x0F000400), new(0x9F200C00, 0x0E200800), new(0x9F200400, 0x0E000000), VectorCopy),
        Create("cryptography", new(0x9E000000, 0x8E000000), new(0xDE000000, 0xDE000000)),
        Create("sve-integer", new EncodingPattern(0xFF000000, 0x04000000)),
        Create("sve-permute", new EncodingPattern(0xFF000000, 0x05000000)),
        Create("sve-predicate", new EncodingPattern(0xFE000000, 0x24000000)),
        Create("sve2-integer", new EncodingPattern(0xFE000000, 0x44000000)),
        Create("sve-floating-point", new EncodingPattern(0xFE000000, 0x64000000)),
        Create("sve-memory", new EncodingPattern(0x9E000000, 0x84000000)),
        Create("sme", new(0xDE000000, 0x80000000), new(0xFF000000, 0xC0000000), new(0xFE000000, 0xE0000000)),
        Create("sme-multi-vector", new EncodingPattern(0xFF000000, 0xC1000000)),
    };

    private static EncodingGroup Create(string name, params EncodingPattern[] patterns) => new(name, patterns, Array.Empty<EncodingPattern>());
}
