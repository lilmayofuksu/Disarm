namespace Disarm.InternalDisassembly;

/// <summary>
/// SME2 instructions that use a lookup table, which is ZT0 except in one form of LUTI6. The loads and stores of ZT0 are in <see cref="Arm64SmeMemory"/>.
/// </summary>
internal static class Arm64SmeLookupTables
{
    public static Arm64Instruction DisassembleMove(uint instruction)
    {
        if (instruction.TestBit(15) || instruction.GetBits(5, 7) != 0b0011111)
            return Arm64Instruction.Undefined;

        var register = Arm64Operand.FromRegister(instruction.GetX(0));
        var element = Arm64Operand.FromElement(Arm64Register.ZT0, Arm64ArrangementSpecifier.None, (int)instruction.GetBits(12, 3) * 8);
        var isMoveToTable = instruction.TestBit(17);

        return new()
        {
            Mnemonic = Arm64Mnemonic.MOVT,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = isMoveToTable ? element : register,
            Op1 = isMoveToTable ? register : element,
        };
    }

    /// <summary>
    /// The move of a vector to one of the parts of ZT0 that are as long as the vector.
    /// </summary>
    public static Arm64Instruction DisassembleVectorMove(uint instruction)
    {
        if (instruction.GetBits(14, 2) != 0 || instruction.GetBits(5, 7) != 0b0011111)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.MOVT,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64Operand.FromElement(Arm64Register.ZT0, Arm64ArrangementSpecifier.None, 0) with
            {
                VectorElement = new(Arm64VectorElementWidth.Vector, (int)instruction.GetBits(12, 2)),
            },
            Op1 = Arm64Operand.FromRegister(instruction.GetZ(0)),
        };
    }

    /// <summary>
    /// LUTI6 that writes 1 vector.
    /// </summary>
    public static Arm64Instruction DisassembleSixBitLookup(uint instruction)
    {
        if (instruction.GetBits(10, 6) != 0b010000)
            return Arm64Instruction.Undefined;

        return CreateLookup(
            Arm64Mnemonic.LUTI6,
            Arm64Operand.FromRegister(instruction.GetZ(0), Arm64ArrangementSpecifier.B),
            Arm64Operand.FromRegister(instruction.GetZ(5)));
    }

    /// <summary>
    /// LUTI6 (top byte 0xC1) that writes 4 vectors of halfwords, with the table in 2 vectors. Bit 22 selects one half of the indices.
    /// </summary>
    public static Arm64Instruction DisassembleSixBitLookupInVectors(uint instruction)
    {
        if (instruction.TestBit(23)
            || !instruction.TestBit(10)
            || !TryGetGroup(instruction.GetBits(0, 5), 4, instruction.TestBit(11), Arm64ArrangementSpecifier.H, out var vectors))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.LUTI6,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = vectors,
            Op1 = Arm64Operand.FromRegisterList(instruction.GetZ(5), 2, Arm64ArrangementSpecifier.H),
            Op2 = Arm64Operand.FromIndexedRegisterList(instruction.GetZ(16), 2, Arm64ArrangementSpecifier.None, (int)instruction.GetBits(22, 1)),
        };
    }

    /// <summary>
    /// LUTI2 (bit 18 set) and LUTI4, which write 1 vector (bit 22 set), or 2 or 4 that are consecutive or, with bit 20 set, strided.
    /// </summary>
    public static Arm64Instruction DisassembleLookup(uint instruction)
    {
        var size = instruction.GetBits(12, 2);
        if (size == 3 || instruction.GetBits(10, 2) != 0)
            return Arm64Instruction.Undefined;

        if (!instruction.TestBit(22) && instruction.GetBits(14, 2) == 0)
            return DisassembleLookupWithAllIndices(instruction);

        var hasTwoBitIndices = instruction.TestBit(18);
        var destination = instruction.GetBits(0, 5);
        var arrangement = Arm64SveUtils.ToArrangement(size);
        Arm64Operand vectors;
        int lowestIndexBit;

        if (instruction.TestBit(22))
        {
            vectors = Arm64Operand.FromRegister(Arm64Register.Z0 + (int)destination, arrangement);
            lowestIndexBit = 14;
        }
        else
        {
            var isStrided = instruction.TestBit(20);
            var isGroupOfTwo = instruction.TestBit(14);

            //Strided vectors are bytes or halfwords, and LUTI4 can't fill 4 vectors of bytes
            if (isStrided && size == 2 || !isGroupOfTwo && !hasTwoBitIndices && size == 0)
                return Arm64Instruction.Undefined;

            if (!TryGetGroup(destination, isGroupOfTwo ? 2 : 4, isStrided, arrangement, out vectors))
                return Arm64Instruction.Undefined;

            lowestIndexBit = isGroupOfTwo ? 15 : 16;
        }

        //The index ends below the opcode: bit 17 is part of it for LUTI2, but always set for LUTI4
        var indexBits = (hasTwoBitIndices ? 18 : 17) - lowestIndexBit;
        return CreateLookup(
            hasTwoBitIndices ? Arm64Mnemonic.LUTI2 : Arm64Mnemonic.LUTI4,
            vectors,
            Arm64Operand.FromElement(instruction.GetZ(5), Arm64ArrangementSpecifier.None, (int)instruction.GetBits(lowestIndexBit, indexBits)));
    }

    /// <summary>
    /// LUTI4 (bit 16 set) and LUTI6 that write 4 vectors of bytes and take every index in 2 or 3 vectors, instead of a part of one.
    /// </summary>
    private static Arm64Instruction DisassembleLookupWithAllIndices(uint instruction)
    {
        var hasFourBitIndices = instruction.TestBit(16);
        if (instruction.TestBit(18)
            || instruction.GetBits(12, 2) != 0
            || instruction.GetBits(5, hasFourBitIndices ? 1 : 2) != 0
            || !TryGetGroup(instruction.GetBits(0, 5), 4, instruction.TestBit(20), Arm64ArrangementSpecifier.B, out var vectors))
            return Arm64Instruction.Undefined;

        return hasFourBitIndices
            ? CreateLookup(Arm64Mnemonic.LUTI4, vectors, Arm64Operand.FromRegisterList(instruction.GetZ(5), 2, Arm64ArrangementSpecifier.None))
            : CreateLookup(Arm64Mnemonic.LUTI6, vectors, Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)instruction.GetBits(7, 3), 3, Arm64ArrangementSpecifier.None));
    }

    /// <summary>
    /// The first of consecutive vectors is a multiple of their count. Strided ones start in the first 8 (for 2 vectors) or 4 registers of either half of the register file.
    /// </summary>
    private static bool TryGetGroup(uint firstVector, int count, bool isStrided, Arm64ArrangementSpecifier arrangement, out Arm64Operand vectors)
    {
        vectors = Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)firstVector, count, arrangement, isStrided ? 16 / count : 1);
        return isStrided ? firstVector % 16 < 16 / count : firstVector % count == 0;
    }

    private static Arm64Instruction CreateLookup(Arm64Mnemonic mnemonic, in Arm64Operand vectors, in Arm64Operand indices) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
        Op0 = vectors,
        Op1 = Arm64Operand.FromRegister(Arm64Register.ZT0),
        Op2 = indices,
    };
}
