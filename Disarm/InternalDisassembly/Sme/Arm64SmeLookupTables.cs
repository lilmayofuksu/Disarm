namespace Disarm.InternalDisassembly;

/// <summary>
/// SME2 instructions that use the lookup table ZT0. Its loads and stores are in <see cref="Arm64SmeMemory"/>.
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
    /// LUTI2 (bit 18 set) and LUTI4, which write 1 vector (bit 22 set), or 2 or 4 that are consecutive or, with bit 20 set, strided.
    /// </summary>
    public static Arm64Instruction DisassembleLookup(uint instruction)
    {
        var size = instruction.GetBits(12, 2);
        if (size == 3 || instruction.GetBits(10, 2) != 0)
            return Arm64Instruction.Undefined;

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
            if (!isGroupOfTwo && !instruction.TestBit(15))
                return Arm64Instruction.Undefined;

            //Strided vectors are bytes or halfwords, and LUTI4 can't fill 4 vectors of bytes
            if (isStrided && size == 2 || !isGroupOfTwo && !hasTwoBitIndices && size == 0)
                return Arm64Instruction.Undefined;

            var count = isGroupOfTwo ? 2 : 4;
            if (!isStrided && destination % count != 0 || isStrided && !IsFirstStridedVector(destination, count))
                return Arm64Instruction.Undefined;

            vectors = Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)destination, count, arrangement, isStrided ? 16 / count : 1);
            lowestIndexBit = isGroupOfTwo ? 15 : 16;
        }

        //The index ends below the opcode: bit 17 is part of it for LUTI2, but always set for LUTI4
        var indexBits = (hasTwoBitIndices ? 18 : 17) - lowestIndexBit;
        return new()
        {
            Mnemonic = hasTwoBitIndices ? Arm64Mnemonic.LUTI2 : Arm64Mnemonic.LUTI4,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = vectors,
            Op1 = Arm64Operand.FromRegister(Arm64Register.ZT0),
            Op2 = Arm64Operand.FromElement(instruction.GetZ(5), Arm64ArrangementSpecifier.None, (int)instruction.GetBits(lowestIndexBit, indexBits)),
        };
    }

    /// <summary>
    /// Strided groups start in the first 8 (for 2 vectors) or 4 registers of either half of the register file.
    /// </summary>
    private static bool IsFirstStridedVector(uint vector, int count) => vector % 16 < 16 / count;
}
