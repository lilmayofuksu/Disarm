namespace Disarm.InternalDisassembly;

/// <summary>
/// Exclusive loads and stores, and those with acquire or release semantics.
/// </summary>
internal static partial class Arm64LoadsStores
{
    //By the size, L and o0 fields
    private static readonly Arm64Mnemonic[] ExclusiveMnemonics =
    {
        Arm64Mnemonic.STXRB, Arm64Mnemonic.STLXRB, Arm64Mnemonic.LDXRB, Arm64Mnemonic.LDAXRB,
        Arm64Mnemonic.STXRH, Arm64Mnemonic.STLXRH, Arm64Mnemonic.LDXRH, Arm64Mnemonic.LDAXRH,
        Arm64Mnemonic.STXR, Arm64Mnemonic.STLXR, Arm64Mnemonic.LDXR, Arm64Mnemonic.LDAXR,
        Arm64Mnemonic.STXR, Arm64Mnemonic.STLXR, Arm64Mnemonic.LDXR, Arm64Mnemonic.LDAXR,
    };

    private static readonly Arm64Mnemonic[] OrderedMnemonics =
    {
        Arm64Mnemonic.STLLRB, Arm64Mnemonic.STLRB, Arm64Mnemonic.LDLARB, Arm64Mnemonic.LDARB,
        Arm64Mnemonic.STLLRH, Arm64Mnemonic.STLRH, Arm64Mnemonic.LDLARH, Arm64Mnemonic.LDARH,
        Arm64Mnemonic.STLLR, Arm64Mnemonic.STLR, Arm64Mnemonic.LDLAR, Arm64Mnemonic.LDAR,
        Arm64Mnemonic.STLLR, Arm64Mnemonic.STLR, Arm64Mnemonic.LDLAR, Arm64Mnemonic.LDAR,
    };

    //By the size and opc fields
    private static readonly Arm64Mnemonic[] OrderedUnscaledMnemonics =
    {
        Arm64Mnemonic.STLURB, Arm64Mnemonic.LDAPURB, Arm64Mnemonic.LDAPURSB, Arm64Mnemonic.LDAPURSB,
        Arm64Mnemonic.STLURH, Arm64Mnemonic.LDAPURH, Arm64Mnemonic.LDAPURSH, Arm64Mnemonic.LDAPURSH,
        Arm64Mnemonic.STLUR, Arm64Mnemonic.LDAPUR, Arm64Mnemonic.LDAPURSW, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.STLUR, Arm64Mnemonic.LDAPUR, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
    };

    private static Arm64Instruction LoadStoreExclusive(uint instruction) => CreateExclusiveTransfer(ExclusiveMnemonics[GetSizeAndOrderIndex(instruction)], instruction);

    private static Arm64Instruction CreateExclusiveTransfer(Arm64Mnemonic mnemonic, uint instruction)
    {
        var transferred = GetRegisterOfSize(instruction, 0);

        //Stores write to Ws whether they succeeded
        return instruction.TestBit(22)
            ? CreateTransfer(mnemonic, Arm64Operand.FromRegister(transferred), instruction)
            : CreateTransfer(mnemonic, instruction.GetW(16), transferred, instruction);
    }

    private static Arm64Instruction LoadStoreExclusivePair(uint instruction)
    {
        var isOrdered = instruction.TestBit(15);
        var firstRegister = instruction.TestBit(30) ? Arm64Register.X0 : Arm64Register.W0;
        var first = firstRegister + (int)instruction.GetBits(0, 5);
        var second = firstRegister + (int)instruction.GetBits(10, 5);

        if (instruction.TestBit(22))
            return CreateTransfer(isOrdered ? Arm64Mnemonic.LDAXP : Arm64Mnemonic.LDXP, first, second, instruction);

        return new()
        {
            Mnemonic = isOrdered ? Arm64Mnemonic.STLXP : Arm64Mnemonic.STXP,
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = Arm64Operand.FromRegister(instruction.GetW(16)),
            Op1 = Arm64Operand.FromRegister(first),
            Op2 = Arm64Operand.FromRegister(second),
            Op3 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };
    }

    private static Arm64Instruction LoadStoreOrdered(uint instruction) =>
        CreateTransfer(OrderedMnemonics[GetSizeAndOrderIndex(instruction)], Arm64Operand.FromRegister(GetRegisterOfSize(instruction, 0)), instruction);

    private static Arm64Instruction LoadStoreOrderedUnscaled(uint instruction) =>
        LoadStoreSignedOffset(instruction, OrderedUnscaledMnemonics, Arm64Mnemonic.STLUR, Arm64Mnemonic.LDAPUR);

    /// <summary>
    /// Decodes LDIAPP, STILP, LDAP, LDAPP, STLP and the forms of LDAPR and STLR that update their base. The offset is always the size of the transfer.
    /// </summary>
    private static Arm64Instruction LoadStoreOrderedPairOrWriteBack(uint instruction)
    {
        var is64Bit = instruction.TestBit(30);
        var isLoad = instruction.TestBit(22);
        var operation = instruction.GetBits(12, 4);
        var registerSize = is64Bit ? 8 : 4;
        var first = is64Bit ? instruction.GetX(0) : instruction.GetW(0);

        if (instruction.TestBit(23))
        {
            if (operation != 0 || instruction.GetBits(16, 5) != 0)
                return Arm64Instruction.Undefined;

            return isLoad
                ? CreateTransfer(Arm64Mnemonic.LDAPR, Arm64Operand.FromRegister(first), instruction, registerSize, Arm64MemoryIndexMode.PostIndex)
                : CreateTransfer(Arm64Mnemonic.STLR, Arm64Operand.FromRegister(first), instruction, -registerSize, Arm64MemoryIndexMode.PreIndex);
        }

        var second = is64Bit ? instruction.GetX(16) : instruction.GetW(16);
        var mnemonic = isLoad ? Arm64Mnemonic.LDIAPP : Arm64Mnemonic.STILP;

        return operation switch
        {
            0b0000 when isLoad => CreateTransfer(mnemonic, first, second, instruction, 2 * registerSize, Arm64MemoryIndexMode.PostIndex),
            0b0000 => CreateTransfer(mnemonic, first, second, instruction, -2 * registerSize, Arm64MemoryIndexMode.PreIndex),
            0b0001 => CreateTransfer(mnemonic, first, second, instruction),
            //These are only there for 64-bit registers and without writeback
            0b0101 when is64Bit => CreateTransfer(isLoad ? Arm64Mnemonic.LDAP : Arm64Mnemonic.STLP, first, second, instruction),
            0b0111 when is64Bit && isLoad => CreateTransfer(Arm64Mnemonic.LDAPP, first, second, instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static uint GetSizeAndOrderIndex(uint instruction) => (instruction.GetBits(30, 2) << 2) | (instruction.GetBits(22, 1) << 1) | instruction.GetBits(15, 1);

    private static Arm64Register GetRegisterOfSize(uint instruction, int lowestBit) =>
        instruction.GetBits(30, 2) == 0b11 ? instruction.GetX(lowestBit) : instruction.GetW(lowestBit);
}
