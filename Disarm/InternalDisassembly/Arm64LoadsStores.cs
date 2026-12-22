namespace Disarm.InternalDisassembly;

/// <summary>
/// Loads and stores, except those of whole vector structures.
/// </summary>
internal static partial class Arm64LoadsStores
{
    //By the size and opc fields
    private static readonly Arm64Mnemonic[] ScaledMnemonics =
    {
        Arm64Mnemonic.STRB, Arm64Mnemonic.LDRB, Arm64Mnemonic.LDRSB, Arm64Mnemonic.LDRSB,
        Arm64Mnemonic.STRH, Arm64Mnemonic.LDRH, Arm64Mnemonic.LDRSH, Arm64Mnemonic.LDRSH,
        Arm64Mnemonic.STR, Arm64Mnemonic.LDR, Arm64Mnemonic.LDRSW, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.STR, Arm64Mnemonic.LDR, Arm64Mnemonic.PRFM, Arm64Mnemonic.INVALID,
    };

    private static readonly Arm64Mnemonic[] UnscaledMnemonics =
    {
        Arm64Mnemonic.STURB, Arm64Mnemonic.LDURB, Arm64Mnemonic.LDURSB, Arm64Mnemonic.LDURSB,
        Arm64Mnemonic.STURH, Arm64Mnemonic.LDURH, Arm64Mnemonic.LDURSH, Arm64Mnemonic.LDURSH,
        Arm64Mnemonic.STUR, Arm64Mnemonic.LDUR, Arm64Mnemonic.LDURSW, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.STUR, Arm64Mnemonic.LDUR, Arm64Mnemonic.PRFUM, Arm64Mnemonic.INVALID,
    };

    private static readonly Arm64Mnemonic[] UnprivilegedMnemonics =
    {
        Arm64Mnemonic.STTRB, Arm64Mnemonic.LDTRB, Arm64Mnemonic.LDTRSB, Arm64Mnemonic.LDTRSB,
        Arm64Mnemonic.STTRH, Arm64Mnemonic.LDTRH, Arm64Mnemonic.LDTRSH, Arm64Mnemonic.LDTRSH,
        Arm64Mnemonic.STTR, Arm64Mnemonic.LDTR, Arm64Mnemonic.LDTRSW, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.STTR, Arm64Mnemonic.LDTR, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
    };

    public static Arm64Instruction Disassemble(uint instruction)
    {
        return instruction.GetBits(28, 2) switch
        {
            0b00 => DisassembleExclusiveOrderedOrCompareAndSwap(instruction),
            0b01 when !instruction.TestBit(24) => LoadLiteral(instruction),
            0b01 => DisassembleOrderedOffsetTagOrMemoryCopy(instruction),
            0b10 => LoadStorePair(instruction),
            _ => DisassembleRegisterOrAtomic(instruction),
        };
    }

    private static Arm64Instruction DisassembleExclusiveOrderedOrCompareAndSwap(uint instruction)
    {
        //Vector registers aren't used here
        if (instruction.TestBit(26))
            return Arm64Instruction.Undefined;

        if (instruction.TestBit(24))
            return DisassembleUnprivilegedExclusiveOrCompareAndSwap(instruction);

        var isPairOrCompare = instruction.TestBit(21);
        if (instruction.TestBit(23))
            return isPairOrCompare ? CompareAndSwap(instruction) : LoadStoreOrdered(instruction);

        if (!isPairOrCompare)
            return LoadStoreExclusive(instruction);

        return instruction.TestBit(31) ? LoadStoreExclusivePair(instruction) : CompareAndSwapPair(instruction);
    }

    private static Arm64Instruction DisassembleOrderedOffsetTagOrMemoryCopy(uint instruction)
    {
        var size = instruction.GetBits(30, 2);
        var kind = instruction.GetBits(10, 2);

        if (instruction.TestBit(21))
        {
            if (instruction.TestBit(26))
                return Arm64Instruction.Undefined;

            return size switch
            {
                0b11 => LoadStoreTag(instruction),
                0b10 => Arm64Instruction.Undefined,
                _ => kind switch
                {
                    0b00 => AtomicPair(instruction),
                    0b01 => UnprivilegedAtomicOperation(instruction),
                    0b10 => CheckedCompareAndSwap(instruction),
                    _ => CheckedCompareAndSwapPair(instruction),
                },
            };
        }

        if (kind == 0b01)
            return size == 0 ? MemoryCopyOrSet(instruction) : Arm64Instruction.Undefined;

        if (instruction.TestBit(26))
        {
            return kind switch
            {
                0b00 when size == 0 => MemoryTagSet(instruction),
                0b10 => LoadStoreOrderedUnscaled(instruction),
                _ => Arm64Instruction.Undefined,
            };
        }

        return kind switch
        {
            0b00 => LoadStoreOrderedUnscaled(instruction),
            0b10 when size.TestBit(1) => LoadStoreOrderedPairOrWriteBack(instruction),
            0b11 when size == 0b11 => GuardedControlStackStore(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleRegisterOrAtomic(uint instruction)
    {
        if (instruction.TestBit(24))
            return LoadStoreUnsignedOffset(instruction);

        var kind = instruction.GetBits(10, 2);

        if (instruction.TestBit(21))
        {
            return kind switch
            {
                0b00 when instruction.TestBit(26) => FloatingPointAtomicOperation(instruction),
                0b00 => AtomicMemoryOperation(instruction),
                0b10 => LoadStoreRegisterOffset(instruction),
                _ => LoadAuthenticated(instruction),
            };
        }

        return kind switch
        {
            0b00 => LoadStoreSignedOffset(instruction, UnscaledMnemonics, Arm64Mnemonic.STUR, Arm64Mnemonic.LDUR),
            0b01 => LoadStoreWriteBack(instruction, Arm64MemoryIndexMode.PostIndex),
            0b10 when instruction.TestBit(26) => Arm64Instruction.Undefined,
            0b10 => LoadStoreSignedOffset(instruction, UnprivilegedMnemonics, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID),
            _ => LoadStoreWriteBack(instruction, Arm64MemoryIndexMode.PreIndex),
        };
    }

    private static Arm64Instruction LoadLiteral(uint instruction)
    {
        var opc = instruction.GetBits(30, 2);
        var number = (int)instruction.GetBits(0, 5);
        var isVector = instruction.TestBit(26);

        if (isVector && opc == 0b11)
            return Arm64Instruction.Undefined;

        var target = opc switch
        {
            0b00 => Arm64Operand.FromRegister((isVector ? Arm64Register.S0 : Arm64Register.W0) + number),
            0b01 => Arm64Operand.FromRegister((isVector ? Arm64Register.D0 : Arm64Register.X0) + number),
            0b10 => Arm64Operand.FromRegister((isVector ? Arm64Register.V0 : Arm64Register.X0) + number),
            _ => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.PrefetchOperation, number),
        };

        return new()
        {
            Mnemonic = opc switch
            {
                0b10 when !isVector => Arm64Mnemonic.LDRSW,
                0b11 => Arm64Mnemonic.PRFM,
                _ => Arm64Mnemonic.LDR,
            },
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = target,
            Op1 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(5, 19) * 4L),
        };
    }

    private static Arm64Instruction LoadStorePair(uint instruction)
    {
        var opc = instruction.GetBits(30, 2);
        var isVector = instruction.TestBit(26);
        var isLoad = instruction.TestBit(22);
        var mode = instruction.GetBits(23, 2);
        var isNonTemporal = mode == 0b00;
        var mnemonic = GetPairMnemonic(opc == 0b11, isNonTemporal, isLoad);
        Arm64Register firstRegister;
        int scale;

        if (isVector)
        {
            firstRegister = opc switch
            {
                0b00 => Arm64Register.S0,
                0b01 => Arm64Register.D0,
                _ => Arm64Register.V0,
            };
            scale = Math.Min(2 + (int)opc, 4);
        }
        else if (opc == 0b01)
        {
            if (isNonTemporal)
                return Arm64Instruction.Undefined;

            //LDPSW loads two words, STGP writes the tag of a whole granule
            mnemonic = isLoad ? Arm64Mnemonic.LDPSW : Arm64Mnemonic.STGP;
            firstRegister = Arm64Register.X0;
            scale = isLoad ? 2 : Arm64CommonUtils.LOG2_TAG_GRANULE;
        }
        else
        {
            firstRegister = opc == 0b00 ? Arm64Register.W0 : Arm64Register.X0;
            scale = opc == 0b00 ? 2 : 3;
        }

        var first = firstRegister + (int)instruction.GetBits(0, 5);
        var second = firstRegister + (int)instruction.GetBits(10, 5);
        var indexMode = mode switch
        {
            0b01 => Arm64MemoryIndexMode.PostIndex,
            0b11 => Arm64MemoryIndexMode.PreIndex,
            _ => Arm64MemoryIndexMode.Offset,
        };

        return CreateTransfer(mnemonic, first, second, instruction, (long)instruction.GetSignedBits(15, 7) << scale, indexMode);
    }

    private static Arm64Mnemonic GetPairMnemonic(bool isUnprivileged, bool isNonTemporal, bool isLoad)
    {
        if (isUnprivileged)
        {
            return isNonTemporal
                ? isLoad ? Arm64Mnemonic.LDTNP : Arm64Mnemonic.STTNP
                : isLoad ? Arm64Mnemonic.LDTP : Arm64Mnemonic.STTP;
        }

        return isNonTemporal
            ? isLoad ? Arm64Mnemonic.LDNP : Arm64Mnemonic.STNP
            : isLoad ? Arm64Mnemonic.LDP : Arm64Mnemonic.STP;
    }

    private static Arm64Instruction LoadStoreUnsignedOffset(uint instruction)
    {
        var mnemonic = GetScaledMnemonic(instruction);
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return CreateTransfer(mnemonic, GetTransferredOperand(instruction, mnemonic), instruction, (long)instruction.GetBits(10, 12) << GetScale(instruction));
    }

    private static Arm64Instruction LoadStoreWriteBack(uint instruction, Arm64MemoryIndexMode indexMode)
    {
        var mnemonic = GetScaledMnemonic(instruction);

        //A prefetch can't update its base
        if (mnemonic is Arm64Mnemonic.INVALID or Arm64Mnemonic.PRFM)
            return Arm64Instruction.Undefined;

        return CreateTransfer(mnemonic, GetTransferredOperand(instruction, mnemonic), instruction, instruction.GetSignedBits(12, 9), indexMode);
    }

    private static Arm64Instruction LoadStoreSignedOffset(uint instruction, Arm64Mnemonic[] generalMnemonics, Arm64Mnemonic vectorStore, Arm64Mnemonic vectorLoad)
    {
        var mnemonic = GetMnemonic(instruction, generalMnemonics, vectorStore, vectorLoad);
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return CreateTransfer(mnemonic, GetTransferredOperand(instruction, mnemonic), instruction, instruction.GetSignedBits(12, 9));
    }

    private static Arm64Instruction LoadStoreRegisterOffset(uint instruction)
    {
        var option = instruction.GetBits(13, 3);
        var mnemonic = GetScaledMnemonic(instruction);
        if (mnemonic == Arm64Mnemonic.INVALID || !option.TestBit(1))
            return Arm64Instruction.Undefined;

        if (mnemonic == Arm64Mnemonic.PRFM && instruction.GetBits(3, 2) == 0b11)
            return RangePrefetch(instruction);

        var is64BitOffset = option.TestBit(0);
        var isShifted = instruction.TestBit(12);
        var result = CreateTransfer(mnemonic, GetTransferredOperand(instruction, mnemonic), instruction, 0);
        result.MemAddendReg = is64BitOffset ? instruction.GetX(16) : instruction.GetW(16);

        if (isShifted)
            result.MemExtendOrShiftAmount = GetScale(instruction);

        if (option != 0b011)
        {
            result.MemExtendType = (Arm64ExtendType)option;
            result.MemHasExplicitExtendAmount = isShifted;
        }
        else if (isShifted)
            result.MemShiftType = Arm64ShiftType.LSL;

        return result;
    }

    private static Arm64Instruction RangePrefetch(uint instruction)
    {
        //The operation is spread over what a prefetch with a register offset has as option<2>, option<0>, S and Rt<2:0>
        var operation = (instruction.GetBits(15, 1) << 5) | (instruction.GetBits(12, 2) << 3) | instruction.GetBits(0, 3);

        return new()
        {
            Mnemonic = Arm64Mnemonic.RPRFM,
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.RangePrefetchOperation, operation),
            Op1 = Arm64Operand.FromRegister(instruction.GetX(16)),
            Op2 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };
    }

    private static Arm64Instruction LoadAuthenticated(uint instruction)
    {
        if (instruction.GetBits(30, 2) != 0b11 || instruction.TestBit(26))
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.TestBit(23) ? Arm64Mnemonic.LDRAB : Arm64Mnemonic.LDRAA;
        var indexMode = instruction.TestBit(11) ? Arm64MemoryIndexMode.PreIndex : Arm64MemoryIndexMode.Offset;

        //The sign of the offset is apart from the rest of it, in bit 22
        var offset = (long)instruction.GetBits(12, 9) - (instruction.TestBit(22) ? 512 : 0);

        var result = CreateTransfer(mnemonic, Arm64Operand.FromRegister(instruction.GetX(0)), instruction, offset * 8, indexMode);
        result.MnemonicCategory = Arm64MnemonicCategory.PointerAuthentication;
        return result;
    }

    private static Arm64Instruction GuardedControlStackStore(uint instruction)
    {
        return instruction.GetBits(12, 12) switch
        {
            0b0001_1111_0000 => CreateTransfer(Arm64Mnemonic.GCSSTR, Arm64Operand.FromRegister(instruction.GetX(0)), instruction),
            0b0001_1111_0001 => CreateTransfer(Arm64Mnemonic.GCSSTTR, Arm64Operand.FromRegister(instruction.GetX(0)), instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Mnemonic GetScaledMnemonic(uint instruction) => GetMnemonic(instruction, ScaledMnemonics, Arm64Mnemonic.STR, Arm64Mnemonic.LDR);

    /// <summary>
    /// Finds the mnemonic from the size, V and opc fields that most loads and stores have in the same place.
    /// </summary>
    private static Arm64Mnemonic GetMnemonic(uint instruction, Arm64Mnemonic[] generalMnemonics, Arm64Mnemonic vectorStore, Arm64Mnemonic vectorLoad)
    {
        var size = instruction.GetBits(30, 2);
        var opc = instruction.GetBits(22, 2);

        if (!instruction.TestBit(26))
            return generalMnemonics[(size << 2) | opc];

        //The high bit of opc makes it a 128-bit register, which leaves nothing for the size to say
        if (opc.TestBit(1) && size != 0)
            return Arm64Mnemonic.INVALID;

        return opc.TestBit(0) ? vectorLoad : vectorStore;
    }

    /// <summary>
    /// Reads what is loaded, stored or prefetched, from the same fields as <see cref="GetMnemonic"/>.
    /// </summary>
    private static Arm64Operand GetTransferredOperand(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(30, 2);
        var opc = instruction.GetBits(22, 2);
        var number = (int)instruction.GetBits(0, 5);

        if (mnemonic is Arm64Mnemonic.PRFM or Arm64Mnemonic.PRFUM)
            return Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.PrefetchOperation, number);

        if (instruction.TestBit(26))
        {
            var firstVectorRegister = size switch
            {
                _ when opc.TestBit(1) => Arm64Register.V0,
                0b00 => Arm64Register.B0,
                0b01 => Arm64Register.H0,
                0b10 => Arm64Register.S0,
                _ => Arm64Register.D0,
            };
            return Arm64Operand.FromRegister(firstVectorRegister + number);
        }

        //Opc 10 sign-extends to 64 bits, 11 to 32
        var is64Bit = size == 0b11 || opc == 0b10;
        return Arm64Operand.FromRegister((is64Bit ? Arm64Register.X0 : Arm64Register.W0) + number);
    }

    /// <summary>
    /// Returns the power of two an offset is multiplied by, which is the size of the transfer.
    /// </summary>
    private static int GetScale(uint instruction)
    {
        var is128Bit = instruction.TestBit(26) && instruction.TestBit(23);
        return is128Bit ? 4 : (int)instruction.GetBits(30, 2);
    }

    private static Arm64Instruction CreateTransfer(Arm64Mnemonic mnemonic, Arm64Operand transferred, uint instruction, long offset = 0, Arm64MemoryIndexMode indexMode = Arm64MemoryIndexMode.Offset) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
        Op0 = transferred,
        Op1 = Arm64Operand.FromMemory(),
        MemBase = instruction.GetXOrSp(5),
        MemOffset = offset,
        MemIndexMode = indexMode,
    };

    private static Arm64Instruction CreateTransfer(Arm64Mnemonic mnemonic, Arm64Register first, Arm64Register second, uint instruction, long offset = 0, Arm64MemoryIndexMode indexMode = Arm64MemoryIndexMode.Offset) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
        Op0 = Arm64Operand.FromRegister(first),
        Op1 = Arm64Operand.FromRegister(second),
        Op2 = Arm64Operand.FromMemory(),
        MemBase = instruction.GetXOrSp(5),
        MemOffset = offset,
        MemIndexMode = indexMode,
    };
}
