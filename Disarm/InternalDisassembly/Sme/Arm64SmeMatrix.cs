namespace Disarm.InternalDisassembly;

/// <summary>
/// SME outer products, moves, tile operations, loads and stores (every top byte but 0xC1).
/// </summary>
internal static class Arm64SmeMatrix
{
    public static Arm64Instruction Disassemble(uint instruction) => (instruction >> 24) switch
    {
        0x80 or 0x81 => Arm64SmeOuterProducts.Disassemble(instruction),
        0xA0 or 0xA1 when instruction.TestBit(23) => Arm64SmeOuterProducts.DisassembleInteger(instruction),
        0xA0 or 0xA1 => Arm64SmeMemory.DisassembleMultiVector(instruction),
        0xC0 => DisassembleTileOperation(instruction),
        0xE0 or 0xE1 => Arm64SmeMemory.DisassembleArray(instruction),
        _ => Arm64Instruction.Undefined,
    };

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        if (instruction.Mnemonic == Arm64Mnemonic.MOVA)
            instruction.Mnemonic = Arm64Mnemonic.MOV;
    }

    private static Arm64Instruction DisassembleTileOperation(uint instruction)
    {
        var size = instruction.GetBits(22, 2);

        return instruction.GetBits(16, 6) switch
        {
            0b000000 or 0b000001 => Arm64SmeMoves.DisassembleVectorToSlice(instruction),
            0b000010 or 0b000011 => Arm64SmeMoves.DisassembleSliceToVector(instruction),
            0b000100 => Arm64SmeMoves.DisassembleVectorGroupToArray(instruction),
            0b000110 => Arm64SmeMoves.DisassembleArrayToVectorGroup(instruction),
            0b001000 when size == 0 => DisassembleZeroTiles(instruction),
            0b001000 when instruction == 0xC0480001 => DisassembleZeroLookupTable(),
            0b001000 when size == 3 => Arm64SmeLookupTables.DisassembleSixBitLookup(instruction),
            >= 0b001100 and <= 0b001111 when size == 0 => DisassembleZeroVectorGroups(instruction),
            0b001100 or 0b001110 when size == 1 => Arm64SmeLookupTables.DisassembleMove(instruction),
            0b001111 when size == 1 => Arm64SmeLookupTables.DisassembleVectorMove(instruction),
            0b010000 or 0b010001 when size >= 2 => DisassembleAddToTile(instruction),
            >= 0b001010 and <= 0b001111 when size >= 2 => Arm64SmeLookupTables.DisassembleLookup(instruction),
            >= 0b011010 and <= 0b011111 when size == 2 => Arm64SmeLookupTables.DisassembleLookup(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleZeroTiles(uint instruction)
    {
        if (instruction.GetBits(8, 8) != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.ZERO,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.TileMask, instruction.GetBits(0, 8)),
        };
    }

    private static Arm64Instruction DisassembleZeroLookupTable() => new()
    {
        Mnemonic = Arm64Mnemonic.ZERO,
        MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
        Op0 = Arm64Operand.FromRegisterList(Arm64Register.ZT0, 1, Arm64ArrangementSpecifier.None),
    };

    private static Arm64Instruction DisassembleZeroVectorGroups(uint instruction)
    {
        //Bits 17:15 select the size of the vector group and the number of consecutive vectors, which leaves less room for the offset
        var (groupSize, vectorCount, offsetBits) = instruction.GetBits(15, 3) switch
        {
            0b000 => (2, 1, 3),
            0b001 => (0, 2, 3),
            0b010 => (2, 2, 2),
            0b011 => (4, 2, 2),
            0b100 => (4, 1, 3),
            0b101 => (0, 4, 2),
            0b110 => (2, 4, 1),
            _ => (4, 4, 1),
        };

        var offset = instruction.GetBits(0, 13);
        if (offset >> offsetBits != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.ZERO,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64SmeOperands.FromArrayVectors(instruction, (int)offset * vectorCount, vectorCount, groupSize) with { Arrangement = Arm64ArrangementSpecifier.D },
        };
    }

    private static Arm64Instruction DisassembleAddToTile(uint instruction)
    {
        //Word tiles have a 2-bit number, doubleword tiles a 3-bit one
        var is64Bit = instruction.TestBit(22);
        if (instruction.GetBits(is64Bit ? 3 : 2, is64Bit ? 2 : 3) != 0)
            return Arm64Instruction.Undefined;

        var arrangement = is64Bit ? Arm64ArrangementSpecifier.D : Arm64ArrangementSpecifier.S;
        return new()
        {
            Mnemonic = instruction.TestBit(16) ? Arm64Mnemonic.ADDVA : Arm64Mnemonic.ADDHA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64SmeOperands.FromTile(instruction.GetBits(0, 3), arrangement),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
            Op2 = Arm64Operand.FromPredicate(instruction.GetPredicate(13, 3), Arm64PredicateMode.Merging),
            Op3 = Arm64Operand.FromRegister(instruction.GetZ(5), arrangement),
        };
    }
}
