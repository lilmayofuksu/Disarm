namespace Disarm.InternalDisassembly;

/// <summary>
/// Builds the operands that are parts of ZA.
/// </summary>
internal static class Arm64SmeOperands
{
    public static Arm64Operand FromTile(uint number, Arm64ArrangementSpecifier arrangement) => new()
    {
        Kind = Arm64OperandKind.Tile,
        Register = Arm64Register.ZA,
        TileNumber = (int)number,
        Arrangement = arrangement,
    };

    /// <summary>
    /// A slice of a tile, where <paramref name="tileAndOffset"/> is the 4-bit field that holds the tile number above the offset.
    /// There is one tile of bytes and there are 16 of quadwords, so the larger the elements, the more bits the tile number takes.
    /// </summary>
    public static Arm64Operand FromSlice(uint instruction, uint tileAndOffset, uint size)
    {
        var offsetBits = 4 - (int)size;
        return FromSlices(instruction, tileAndOffset >> offsetBits, size, tileAndOffset & ((1u << offsetBits) - 1));
    }

    /// <summary>
    /// Consecutive slices of a tile. Bit 15 has their direction and bits 14:13 the index register, in every instruction that takes slices.
    /// </summary>
    public static Arm64Operand FromSlices(uint instruction, uint tile, uint size, uint offset, int count = 1) => new()
    {
        Kind = Arm64OperandKind.Slice,
        Register = Arm64Register.ZA,
        TileNumber = (int)tile,
        SliceDirection = instruction.TestBit(15) ? Arm64SliceDirection.Vertical : Arm64SliceDirection.Horizontal,
        Arrangement = Arm64SveUtils.ToArrangement(size),
        IndexRegister = GetSliceIndexRegister(instruction),
        Immediate = offset,
        SliceCount = count,
    };

    /// <summary>
    /// Vectors of ZA as a whole, selected by W8 to W11.
    /// </summary>
    public static Arm64Operand FromArrayVectors(uint instruction, int offset, int count, int vectorGroupSize) => new()
    {
        Kind = Arm64OperandKind.Slice,
        Register = Arm64Register.ZA,
        IndexRegister = Arm64Register.W8 + (int)instruction.GetBits(13, 2),
        Immediate = offset,
        SliceCount = count,
        VectorGroupSize = vectorGroupSize,
    };

    /// <summary>
    /// The register from W12 to W15 that selects a slice.
    /// </summary>
    public static Arm64Register GetSliceIndexRegister(uint instruction) => Arm64Register.W12 + (int)instruction.GetBits(13, 2);
}
