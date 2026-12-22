namespace Disarm.InternalDisassembly;

/// <summary>
/// SME moves between vectors and ZA.
/// </summary>
internal static class Arm64SmeMoves
{
    public static Arm64Instruction DisassembleVectorToSlice(uint instruction)
    {
        if (!TryGetElementSize(instruction, out var size) || instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.MOVA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64SmeOperands.FromSlice(instruction, instruction.GetBits(0, 4), size),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(size)),
        };
    }

    public static Arm64Instruction DisassembleSliceToVector(uint instruction)
    {
        if (!TryGetElementSize(instruction, out var size))
            return Arm64Instruction.Undefined;

        var vector = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64SveUtils.ToArrangement(size));
        var slice = Arm64SmeOperands.FromSlice(instruction, instruction.GetBits(5, 4), size);

        if (!instruction.TestBit(9))
        {
            return new()
            {
                Mnemonic = Arm64Mnemonic.MOVA,
                MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
                Op0 = vector,
                Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
                Op2 = slice,
            };
        }

        //MOVAZ has no predicate, its field has to be zero
        if (instruction.GetBits(10, 3) != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.MOVAZ,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = vector,
            Op1 = slice,
        };
    }

    public static Arm64Instruction DisassembleVectorGroupToArray(uint instruction)
    {
        if (instruction.GetBits(3, 2) != 0
            || !TryGetVectorGroup(instruction, instruction.GetBits(5, 5), out var vectors)
            || !TryGetArrayGroup(instruction, instruction.GetBits(0, 3), out var array))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.MOVA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = array,
            Op1 = vectors,
        };
    }

    public static Arm64Instruction DisassembleArrayToVectorGroup(uint instruction)
    {
        if (instruction.TestBit(8)
            || !TryGetVectorGroup(instruction, instruction.GetBits(0, 5), out var vectors)
            || !TryGetArrayGroup(instruction, instruction.GetBits(5, 3), out var array))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = instruction.TestBit(9) ? Arm64Mnemonic.MOVAZ : Arm64Mnemonic.MOVA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = vectors,
            Op1 = array,
        };
    }

    /// <summary>
    /// Bit 16 turns doublewords into quadwords.
    /// </summary>
    private static bool TryGetElementSize(uint instruction, out uint size)
    {
        size = instruction.GetBits(22, 2);
        if (!instruction.TestBit(16))
            return true;

        return size++ == 3;
    }

    /// <summary>
    /// Bit 10 selects 2 or 4 vectors, the first of them is a multiple of that.
    /// </summary>
    private static bool TryGetVectorGroup(uint instruction, uint firstVector, out Arm64Operand vectors)
    {
        var count = instruction.TestBit(10) ? 4 : 2;
        var arrangement = instruction.TestBit(11) ? Arm64ArrangementSpecifier.D : Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2));
        vectors = Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)firstVector, count, arrangement);
        return firstVector % count == 0;
    }

    /// <summary>
    /// The 2 or 4 slices or array vectors that go with a vector group. Bit 11 selects vectors of ZA as a whole rather than slices of a tile.
    /// </summary>
    private static bool TryGetArrayGroup(uint instruction, uint tileAndOffset, out Arm64Operand array)
    {
        array = default;
        if (instruction.TestBit(12))
            return false;

        var count = instruction.TestBit(10) ? 4 : 2;
        var size = instruction.GetBits(22, 2);

        if (instruction.TestBit(11))
        {
            array = Arm64SmeOperands.FromArrayVectors(instruction, (int)tileAndOffset, 1, count) with { Arrangement = Arm64ArrangementSpecifier.D };
            return size == 0 && !instruction.TestBit(15);
        }

        //The offset is a multiple of the slice count. 4 slices are all of a doubleword tile, and only those need the third bit for the tile number.
        var offsetBits = count == 2 ? 3 - (int)size : Math.Max(2 - (int)size, 0);
        if (count == 4 && size != 3 && tileAndOffset > 3)
            return false;

        array = Arm64SmeOperands.FromSlices(instruction, tileAndOffset >> offsetBits, size, (tileAndOffset & ((1u << offsetBits) - 1)) * (uint)count, count);
        return true;
    }
}
