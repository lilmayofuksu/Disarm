namespace Disarm.InternalDisassembly;

/// <summary>
/// Loads and stores of one to four vector registers.
/// </summary>
internal static class Arm64StructureLoadsStores
{
    //Indexed by the number of elements in a structure, minus one
    private static readonly Arm64Mnemonic[] LoadMnemonics = { Arm64Mnemonic.LD1, Arm64Mnemonic.LD2, Arm64Mnemonic.LD3, Arm64Mnemonic.LD4 };
    private static readonly Arm64Mnemonic[] StoreMnemonics = { Arm64Mnemonic.ST1, Arm64Mnemonic.ST2, Arm64Mnemonic.ST3, Arm64Mnemonic.ST4 };
    private static readonly Arm64Mnemonic[] ReplicatingLoadMnemonics = { Arm64Mnemonic.LD1R, Arm64Mnemonic.LD2R, Arm64Mnemonic.LD3R, Arm64Mnemonic.LD4R };

    public static Arm64Instruction Disassemble(uint instruction) => instruction.TestBit(24)
        ? DisassembleSingleStructure(instruction)
        : DisassembleMultipleStructures(instruction);

    private static Arm64Instruction DisassembleMultipleStructures(uint instruction)
    {
        var hasUnallocatedBits = IsPostIndexed(instruction) ? instruction.TestBit(21) : instruction.GetBits(16, 6) != 0;
        if (hasUnallocatedBits)
            return Arm64Instruction.Undefined;

        var (elementsPerStructure, registerCount) = instruction.GetBits(12, 4) switch
        {
            0b0000 => (4, 4),
            0b0010 => (1, 4),
            0b0100 => (3, 3),
            0b0110 => (1, 3),
            0b0111 => (1, 1),
            0b1000 => (2, 2),
            0b1010 => (1, 2),
            _ => default,
        };

        if (registerCount == 0)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        if (arrangement == Arm64ArrangementSpecifier.OneD && elementsPerStructure != 1)
            return Arm64Instruction.Undefined;

        var mnemonics = IsLoad(instruction) ? LoadMnemonics : StoreMnemonics;
        var registers = Arm64Operand.FromRegisterList(GetFirstRegister(instruction), registerCount, arrangement);
        var bytesPerRegister = instruction.TestBit(30) ? 16 : 8;
        return CreateInstruction(instruction, mnemonics[elementsPerStructure - 1], registers, bytesPerRegister * registerCount);
    }

    private static Arm64Instruction DisassembleSingleStructure(uint instruction)
    {
        if (!IsPostIndexed(instruction) && instruction.GetBits(16, 5) != 0)
            return DisassembleOrderedSingleStructure(instruction);

        var registerCount = (int)((instruction.GetBits(13, 1) << 1) | instruction.GetBits(21, 1)) + 1;
        var size = instruction.GetBits(10, 2);
        var scale = instruction.GetBits(14, 2);

        if (scale == 0b11)
        {
            if (!IsLoad(instruction) || instruction.TestBit(12))
                return Arm64Instruction.Undefined;

            var replicatedRegisters = Arm64Operand.FromRegisterList(GetFirstRegister(instruction), registerCount, GetArrangement(instruction));
            return CreateInstruction(instruction, ReplicatingLoadMnemonics[registerCount - 1], replicatedRegisters, registerCount << (int)size);
        }

        //The index is Q:S:size, without the bits that larger elements have no use for
        var index = (instruction.GetBits(30, 1) << 3) | instruction.GetBits(10, 3);
        Arm64VectorElementWidth width;
        switch (scale)
        {
            case 0b00:
                width = Arm64VectorElementWidth.B;
                break;
            case 0b01 when !size.TestBit(0):
                width = Arm64VectorElementWidth.H;
                index >>= 1;
                break;
            case 0b10 when size == 0b00:
                width = Arm64VectorElementWidth.S;
                index >>= 2;
                break;
            case 0b10 when size == 0b01 && !instruction.TestBit(12):
                width = Arm64VectorElementWidth.D;
                index >>= 3;
                scale = 0b11;
                break;
            default:
                return Arm64Instruction.Undefined;
        }

        var mnemonics = IsLoad(instruction) ? LoadMnemonics : StoreMnemonics;
        var registers = GetIndexedRegisters(instruction, registerCount, width, (int)index);
        return CreateInstruction(instruction, mnemonics[registerCount - 1], registers, registerCount << (int)scale);
    }

    /// <summary>
    /// LDAP1 and STL1, which are LD1 and ST1 of a doubleword with acquire or release semantics.
    /// </summary>
    private static Arm64Instruction DisassembleOrderedSingleStructure(uint instruction)
    {
        if ((instruction & 0x003FFC00) != 0x00018400)
            return Arm64Instruction.Undefined;

        var mnemonic = IsLoad(instruction) ? Arm64Mnemonic.LDAP1 : Arm64Mnemonic.STL1;
        var register = GetIndexedRegisters(instruction, 1, Arm64VectorElementWidth.D, (int)instruction.GetBits(30, 1));
        return CreateInstruction(instruction, mnemonic, register, sizeof(ulong));
    }

    private static Arm64Instruction CreateInstruction(uint instruction, Arm64Mnemonic mnemonic, in Arm64Operand registers, int accessedBytes)
    {
        var result = new Arm64Instruction
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdStructureLoadOrStore,
            Op0 = registers,
            Op1 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };

        if (!IsPostIndexed(instruction))
            return result;

        result.MemIndexMode = Arm64MemoryIndexMode.PostIndex;

        //In place of the zero register there is an immediate, which is always the size of the access
        var addend = instruction.GetX(16);
        if (addend == Arm64Register.XZR)
            result.MemOffset = accessedBytes;
        else
            result.MemAddendReg = addend;

        return result;
    }

    private static bool IsPostIndexed(uint instruction) => instruction.TestBit(23);

    private static bool IsLoad(uint instruction) => instruction.TestBit(22);

    /// <summary>
    /// The element's size is both its width, like that of any other element, and the arrangement the registers of the list are written with.
    /// </summary>
    private static Arm64Operand GetIndexedRegisters(uint instruction, int registerCount, Arm64VectorElementWidth width, int index) =>
        Arm64Operand.FromIndexedRegisterList(GetFirstRegister(instruction), registerCount, Arm64ArrangementSpecifier.B + (int)width, index) with
        {
            VectorElement = new(width, index),
        };

    private static Arm64Register GetFirstRegister(uint instruction) => Arm64Register.V0 + (int)instruction.GetBits(0, 5);

    private static Arm64ArrangementSpecifier GetArrangement(uint instruction)
    {
        var isFullVector = instruction.TestBit(30);
        return instruction.GetBits(10, 2) switch
        {
            0b00 => isFullVector ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB,
            0b01 => isFullVector ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH,
            0b10 => isFullVector ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS,
            _ => isFullVector ? Arm64ArrangementSpecifier.TwoD : Arm64ArrangementSpecifier.OneD,
        };
    }
}
