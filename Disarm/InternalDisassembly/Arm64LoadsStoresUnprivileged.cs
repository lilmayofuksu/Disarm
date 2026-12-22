namespace Disarm.InternalDisassembly;

/// <summary>
/// Exclusive loads and stores and atomic operations that access memory with the permissions of EL0.
/// </summary>
internal static partial class Arm64LoadsStores
{
    //By the L and o0 fields
    private static readonly Arm64Mnemonic[] UnprivilegedExclusiveMnemonics =
    {
        Arm64Mnemonic.STTXR, Arm64Mnemonic.STLTXR, Arm64Mnemonic.LDTXR, Arm64Mnemonic.LDATXR,
    };

    private static readonly Arm64Mnemonic[] UnprivilegedCompareAndSwapMnemonics =
    {
        Arm64Mnemonic.CAST, Arm64Mnemonic.CASLT, Arm64Mnemonic.CASAT, Arm64Mnemonic.CASALT,
    };

    private static readonly Arm64Mnemonic[] UnprivilegedCompareAndSwapPairMnemonics =
    {
        Arm64Mnemonic.CASPT, Arm64Mnemonic.CASPLT, Arm64Mnemonic.CASPAT, Arm64Mnemonic.CASPALT,
    };

    private static readonly Arm64Mnemonic[] UnprivilegedAtomicMnemonics =
    {
        Arm64Mnemonic.LDTADD, Arm64Mnemonic.LDTADDL, Arm64Mnemonic.LDTADDA, Arm64Mnemonic.LDTADDAL,
        Arm64Mnemonic.LDTCLR, Arm64Mnemonic.LDTCLRL, Arm64Mnemonic.LDTCLRA, Arm64Mnemonic.LDTCLRAL,
        Arm64Mnemonic.LDTSET, Arm64Mnemonic.LDTSETL, Arm64Mnemonic.LDTSETA, Arm64Mnemonic.LDTSETAL,
        Arm64Mnemonic.SWPT, Arm64Mnemonic.SWPTL, Arm64Mnemonic.SWPTA, Arm64Mnemonic.SWPTAL,
    };

    private static Arm64Instruction DisassembleUnprivilegedExclusiveOrCompareAndSwap(uint instruction)
    {
        if (instruction.TestBit(21))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(30, 2);
        var order = GetCompareAndSwapOrder(instruction);

        if (!instruction.TestBit(23))
            return size.TestBit(1) ? CreateExclusiveTransfer(UnprivilegedExclusiveMnemonics[order], instruction) : Arm64Instruction.Undefined;

        return size switch
        {
            0b01 => CreateCompareAndSwapPair(UnprivilegedCompareAndSwapPairMnemonics[order], true, instruction),
            0b11 => CreateTransfer(UnprivilegedCompareAndSwapMnemonics[order], instruction.GetX(16), instruction.GetX(0), instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction UnprivilegedAtomicOperation(uint instruction)
    {
        var row = instruction.GetBits(12, 4) switch
        {
            0b0000 => 0,
            0b0001 => 1,
            0b0011 => 2,
            0b1000 => 3,
            _ => -1,
        };
        if (row < 0)
            return Arm64Instruction.Undefined;

        var is64Bit = instruction.TestBit(30);
        var operand = is64Bit ? instruction.GetX(16) : instruction.GetW(16);
        var oldValue = is64Bit ? instruction.GetX(0) : instruction.GetW(0);

        return CreateTransfer(UnprivilegedAtomicMnemonics[(uint)row * AtomicOrderCount + instruction.GetBits(22, 2)], operand, oldValue, instruction);
    }
}
