namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE loads, stores and prefetches (top bytes 0x84 and up).
/// </summary>
/// <remarks>
/// Sizes are the logarithm of the size in bytes: 0 for B up to 4 for Q. The memory size is that of the data in memory, the element size that of
/// the vector elements it's extended to or truncated from.
/// </remarks>
internal static class Arm64SveMemory
{
    private const uint HalfwordSize = 1;
    private const uint WordSize = 2;
    private const uint DoublewordSize = 3;
    private const uint QuadwordSize = 4;

    //Indexed by the memory size, and the ones that sign-extend follow the ones that zero-extend. A doubleword is never sign-extended.
    private static readonly Arm64Mnemonic[] Loads =
    {
        Arm64Mnemonic.LD1B, Arm64Mnemonic.LD1H, Arm64Mnemonic.LD1W, Arm64Mnemonic.LD1D,
        Arm64Mnemonic.LD1SB, Arm64Mnemonic.LD1SH, Arm64Mnemonic.LD1SW,
    };

    private static readonly Arm64Mnemonic[] FirstFaultLoads =
    {
        Arm64Mnemonic.LDFF1B, Arm64Mnemonic.LDFF1H, Arm64Mnemonic.LDFF1W, Arm64Mnemonic.LDFF1D,
        Arm64Mnemonic.LDFF1SB, Arm64Mnemonic.LDFF1SH, Arm64Mnemonic.LDFF1SW,
    };

    private static readonly Arm64Mnemonic[] NonFaultLoads =
    {
        Arm64Mnemonic.LDNF1B, Arm64Mnemonic.LDNF1H, Arm64Mnemonic.LDNF1W, Arm64Mnemonic.LDNF1D,
        Arm64Mnemonic.LDNF1SB, Arm64Mnemonic.LDNF1SH, Arm64Mnemonic.LDNF1SW,
    };

    private static readonly Arm64Mnemonic[] NonTemporalLoads =
    {
        Arm64Mnemonic.LDNT1B, Arm64Mnemonic.LDNT1H, Arm64Mnemonic.LDNT1W, Arm64Mnemonic.LDNT1D,
        Arm64Mnemonic.LDNT1SB, Arm64Mnemonic.LDNT1SH, Arm64Mnemonic.LDNT1SW,
    };

    private static readonly Arm64Mnemonic[] BroadcastLoads =
    {
        Arm64Mnemonic.LD1RB, Arm64Mnemonic.LD1RH, Arm64Mnemonic.LD1RW, Arm64Mnemonic.LD1RD,
        Arm64Mnemonic.LD1RSB, Arm64Mnemonic.LD1RSH, Arm64Mnemonic.LD1RSW,
    };

    //The 16 byte ones, then the 32 byte ones
    private static readonly Arm64Mnemonic[] BlockBroadcastLoads =
    {
        Arm64Mnemonic.LD1RQB, Arm64Mnemonic.LD1RQH, Arm64Mnemonic.LD1RQW, Arm64Mnemonic.LD1RQD,
        Arm64Mnemonic.LD1ROB, Arm64Mnemonic.LD1ROH, Arm64Mnemonic.LD1ROW, Arm64Mnemonic.LD1ROD,
    };

    //Indexed by the number of registers minus one, then the element size. A single register is the non-temporal load or store.
    private static readonly Arm64Mnemonic[] StructureLoads =
    {
        Arm64Mnemonic.LDNT1B, Arm64Mnemonic.LDNT1H, Arm64Mnemonic.LDNT1W, Arm64Mnemonic.LDNT1D,
        Arm64Mnemonic.LD2B, Arm64Mnemonic.LD2H, Arm64Mnemonic.LD2W, Arm64Mnemonic.LD2D,
        Arm64Mnemonic.LD3B, Arm64Mnemonic.LD3H, Arm64Mnemonic.LD3W, Arm64Mnemonic.LD3D,
        Arm64Mnemonic.LD4B, Arm64Mnemonic.LD4H, Arm64Mnemonic.LD4W, Arm64Mnemonic.LD4D,
    };

    private static readonly Arm64Mnemonic[] StructureStores =
    {
        Arm64Mnemonic.STNT1B, Arm64Mnemonic.STNT1H, Arm64Mnemonic.STNT1W, Arm64Mnemonic.STNT1D,
        Arm64Mnemonic.ST2B, Arm64Mnemonic.ST2H, Arm64Mnemonic.ST2W, Arm64Mnemonic.ST2D,
        Arm64Mnemonic.ST3B, Arm64Mnemonic.ST3H, Arm64Mnemonic.ST3W, Arm64Mnemonic.ST3D,
        Arm64Mnemonic.ST4B, Arm64Mnemonic.ST4H, Arm64Mnemonic.ST4W, Arm64Mnemonic.ST4D,
    };

    private static readonly Arm64Mnemonic[] Stores = { Arm64Mnemonic.ST1B, Arm64Mnemonic.ST1H, Arm64Mnemonic.ST1W, Arm64Mnemonic.ST1D };

    private static readonly Arm64Mnemonic[] Prefetches = { Arm64Mnemonic.PRFB, Arm64Mnemonic.PRFH, Arm64Mnemonic.PRFW, Arm64Mnemonic.PRFD };

    public static Arm64Instruction Disassemble(uint instruction) => instruction.GetBits(25, 7) switch
    {
        0b1000010 => DisassembleGather32AndUnsized(instruction),
        0b1010010 => DisassembleContiguousLoad(instruction),
        0b1100010 => DisassembleGather64(instruction),
        0b1110010 => DisassembleStore(instruction),
        _ => Arm64Instruction.Undefined,
    };

    /// <summary>
    /// Gathers into 32-bit elements, load and broadcast, LDR and the contiguous prefetches.
    /// </summary>
    private static Arm64Instruction DisassembleGather32AndUnsized(uint instruction)
    {
        var size = instruction.GetBits(23, 2);

        if (!instruction.TestBit(15))
        {
            if (size != DoublewordSize)
                return DisassembleGatherWithExtendedOffsets(instruction, WordSize);

            return instruction.TestBit(22)
                ? DisassemblePrefetchScalarPlusImmediate(instruction)
                : DisassembleWholeRegister(instruction, Arm64Mnemonic.LDR);
        }

        if (instruction.TestBit(22))
            return DisassembleBroadcastLoad(instruction);

        if (instruction.TestBit(21))
            return DisassembleGatherVectorPlusImmediate(instruction, WordSize);

        return instruction.GetBits(13, 2) switch
        {
            0b10 => DisassemblePrefetchScalarPlusScalar(instruction),
            0b11 => DisassemblePrefetchVectorPlusImmediate(instruction, WordSize),
            _ => DisassembleNonTemporalGather(instruction, WordSize, !instruction.TestBit(13)),
        };
    }

    /// <summary>
    /// Gathers into 64-bit elements, and the one into 128-bit elements.
    /// </summary>
    private static Arm64Instruction DisassembleGather64(uint instruction)
    {
        if (!instruction.TestBit(15))
            return DisassembleGatherWithExtendedOffsets(instruction, DoublewordSize);

        if (instruction.TestBit(22))
            return DisassembleGatherWith64BitOffsets(instruction);

        if (instruction.TestBit(21))
            return DisassembleGatherVectorPlusImmediate(instruction, DoublewordSize);

        return instruction.GetBits(13, 2) switch
        {
            0b01 => DisassembleQuadwordGather(instruction),
            0b11 => DisassemblePrefetchVectorPlusImmediate(instruction, DoublewordSize),
            _ => DisassembleNonTemporalGather(instruction, DoublewordSize, !instruction.TestBit(14)),
        };
    }

    private static Arm64Instruction DisassembleContiguousLoad(uint instruction) => instruction.GetBits(13, 3) switch
    {
        0b000 => DisassembleBlockBroadcastLoad(instruction, false),
        0b001 when !instruction.TestBit(20) => DisassembleBlockBroadcastLoad(instruction, true),
        0b001 => DisassembleLoadToQuadwords(instruction, true),
        0b010 => DisassembleLoadScalarPlusScalar(instruction, false),
        0b011 => DisassembleLoadScalarPlusScalar(instruction, true),
        0b100 when instruction.GetBits(21, 2) == 0 => DisassembleLoadToQuadwords(instruction, false),
        0b100 when instruction.GetBits(21, 2) == 1 => DisassembleQuadwordStructureLoad(instruction, false),
        0b101 => DisassembleLoadScalarPlusImmediate(instruction),
        0b110 => DisassembleStructureLoad(instruction, false),
        0b111 when !instruction.TestBit(20) => DisassembleStructureLoad(instruction, true),
        0b111 when instruction.GetBits(21, 2) == 0 => DisassembleQuadwordStructureLoad(instruction, true),
        _ => Arm64Instruction.Undefined,
    };

    private static Arm64Instruction DisassembleStore(uint instruction)
    {
        var isWholeRegister = instruction.GetBits(22, 3) == 0b110;

        return instruction.GetBits(13, 3) switch
        {
            0b000 or 0b010 when isWholeRegister => DisassembleWholeRegister(instruction, Arm64Mnemonic.STR),
            0b000 => DisassembleQuadwordStructureStore(instruction),
            0b001 => DisassembleNonTemporalScatter(instruction),
            0b010 => DisassembleStoreFromElements(instruction, false),
            0b011 => DisassembleStructureStore(instruction, false),
            0b101 when instruction.TestBit(22) => DisassembleScatterVectorPlusImmediate(instruction),
            0b101 => DisassembleScatterWith64BitOffsets(instruction),
            0b111 when instruction.TestBit(20) => DisassembleStructureStore(instruction, true),
            0b111 => DisassembleStoreFromElements(instruction, true),
            _ => DisassembleScatterWithExtendedOffsets(instruction),
        };
    }

    #region Contiguous loads and stores

    private static Arm64Instruction DisassembleLoadScalarPlusScalar(uint instruction, bool isFirstFault)
    {
        //Without an index register the first-fault loads start at the base, for the others that isn't allocated
        if (!isFirstFault && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var isSigned = DecodeDataType(instruction.GetBits(23, 2), instruction.GetBits(21, 2), out var memorySize, out var elementSize);
        var result = CreateLoad(instruction, GetLoad(isFirstFault ? FirstFaultLoads : Loads, memorySize, isSigned), elementSize);
        SetScalarPlusScalar(ref result, instruction, memorySize);
        return result;
    }

    private static Arm64Instruction DisassembleLoadScalarPlusImmediate(uint instruction)
    {
        var isSigned = DecodeDataType(instruction.GetBits(23, 2), instruction.GetBits(21, 2), out var memorySize, out var elementSize);
        var result = CreateLoad(instruction, GetLoad(instruction.TestBit(20) ? NonFaultLoads : Loads, memorySize, isSigned), elementSize);
        SetScalarPlusVectorLengths(ref result, instruction, instruction.GetSignedBits(16, 4));
        return result;
    }

    /// <summary>
    /// LD1W and LD1D into 128-bit elements.
    /// </summary>
    private static Arm64Instruction DisassembleLoadToQuadwords(uint instruction, bool hasImmediate)
    {
        var memorySize = instruction.GetBits(23, 2);
        if (memorySize < WordSize || instruction.GetBits(21, 2) != 0)
            return Arm64Instruction.Undefined;
        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var result = CreateLoad(instruction, Loads[memorySize], QuadwordSize);
        SetContiguousAddress(ref result, instruction, hasImmediate, memorySize, 1);
        return result;
    }

    private static Arm64Instruction DisassembleStoreFromElements(uint instruction, bool hasImmediate)
    {
        var memorySize = instruction.GetBits(23, 2);
        var elementSize = instruction.GetBits(21, 2);

        //128-bit elements take the place of two of the element sizes that are smaller than the memory size
        if (elementSize < memorySize)
        {
            var isFromQuadwords = (memorySize, elementSize) is (WordSize, 0) or (DoublewordSize, 2);
            if (!isFromQuadwords)
                return Arm64Instruction.Undefined;
            elementSize = QuadwordSize;
        }

        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var result = CreateStore(instruction, Stores[memorySize], elementSize);
        SetContiguousAddress(ref result, instruction, hasImmediate, memorySize, 1);
        return result;
    }

    /// <summary>
    /// LDR and STR of a whole vector or predicate register.
    /// </summary>
    private static Arm64Instruction DisassembleWholeRegister(uint instruction, Arm64Mnemonic mnemonic)
    {
        if (instruction.TestBit(13))
            return Arm64Instruction.Undefined;

        var isVector = instruction.TestBit(14);
        if (!isVector && instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var result = new Arm64Instruction
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(isVector ? instruction.GetZ(0) : instruction.GetPredicate(0, 4)),
            Op1 = Arm64Operand.FromMemory(),
        };
        SetScalarPlusVectorLengths(ref result, instruction, instruction.GetSignedBits(16, 6) * 8 + (int)instruction.GetBits(10, 3));
        return result;
    }

    #endregion

    #region Structures and non-temporal contiguous loads and stores

    private static Arm64Instruction DisassembleStructureLoad(uint instruction, bool hasImmediate)
    {
        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(23, 2);
        var otherRegisterCount = instruction.GetBits(21, 2);
        var registerCount = (int)otherRegisterCount + 1;
        var result = CreateLoad(instruction, StructureLoads[otherRegisterCount * 4 + size], size, registerCount);
        SetContiguousAddress(ref result, instruction, hasImmediate, size, registerCount);
        return result;
    }

    private static Arm64Instruction DisassembleStructureStore(uint instruction, bool hasImmediate)
    {
        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(23, 2);
        var otherRegisterCount = instruction.GetBits(21, 2);
        var registerCount = (int)otherRegisterCount + 1;
        var result = CreateStore(instruction, StructureStores[otherRegisterCount * 4 + size], size, registerCount);
        SetContiguousAddress(ref result, instruction, hasImmediate, size, registerCount);
        return result;
    }

    private static Arm64Instruction DisassembleQuadwordStructureLoad(uint instruction, bool hasImmediate)
    {
        var mnemonic = instruction.GetBits(23, 2) switch
        {
            1 => Arm64Mnemonic.LD2Q,
            2 => Arm64Mnemonic.LD3Q,
            3 => Arm64Mnemonic.LD4Q,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;
        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var registerCount = (int)instruction.GetBits(23, 2) + 1;
        var result = CreateLoad(instruction, mnemonic, QuadwordSize, registerCount);
        SetContiguousAddress(ref result, instruction, hasImmediate, QuadwordSize, registerCount);
        return result;
    }

    private static Arm64Instruction DisassembleQuadwordStructureStore(uint instruction)
    {
        var mnemonic = instruction.GetBits(22, 3) switch
        {
            1 => Arm64Mnemonic.ST2Q,
            2 => Arm64Mnemonic.ST3Q,
            3 => Arm64Mnemonic.ST4Q,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var hasImmediate = !instruction.TestBit(21);
        if (hasImmediate ? instruction.TestBit(20) : HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var registerCount = (int)instruction.GetBits(22, 3) + 1;
        var result = CreateStore(instruction, mnemonic, QuadwordSize, registerCount);
        SetContiguousAddress(ref result, instruction, hasImmediate, QuadwordSize, registerCount);
        return result;
    }

    #endregion

    #region Load and broadcast

    private static Arm64Instruction DisassembleBroadcastLoad(uint instruction)
    {
        var isSigned = DecodeDataType(instruction.GetBits(23, 2), instruction.GetBits(13, 2), out var memorySize, out var elementSize);
        var result = CreateLoad(instruction, GetLoad(BroadcastLoads, memorySize, isSigned), elementSize);
        result.MemBase = instruction.GetXOrSp(5);
        result.MemOffset = instruction.GetBits(16, 6) << (int)memorySize;
        return result;
    }

    /// <summary>
    /// LD1RQ and LD1RO, which repeat 16 or 32 bytes.
    /// </summary>
    private static Arm64Instruction DisassembleBlockBroadcastLoad(uint instruction, bool hasImmediate)
    {
        var size = instruction.GetBits(23, 2);
        var blockSize = instruction.GetBits(21, 2);
        if (blockSize > 1)
            return Arm64Instruction.Undefined;
        if (!hasImmediate && HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var result = CreateLoad(instruction, BlockBroadcastLoads[blockSize * 4 + size], size);
        if (hasImmediate)
        {
            result.MemBase = instruction.GetXOrSp(5);
            result.MemOffset = instruction.GetSignedBits(16, 4) * (16 << (int)blockSize);
        }
        else
            SetScalarPlusScalar(ref result, instruction, size);

        return result;
    }

    #endregion

    #region Gathers

    private static Arm64Instruction DisassembleGatherWithExtendedOffsets(uint instruction, uint elementSize)
    {
        if (!TryCreateGatherWithOffsets(instruction, elementSize, out var result, out var shift))
            return Arm64Instruction.Undefined;

        SetScalarPlusExtendedVector(ref result, instruction, elementSize, instruction.TestBit(22), shift);
        return result;
    }

    private static Arm64Instruction DisassembleGatherWith64BitOffsets(uint instruction)
    {
        if (!TryCreateGatherWithOffsets(instruction, DoublewordSize, out var result, out var shift))
            return Arm64Instruction.Undefined;

        SetScalarPlus64BitVector(ref result, instruction, shift);
        return result;
    }

    private static Arm64Instruction DisassembleGatherVectorPlusImmediate(uint instruction, uint elementSize)
    {
        var memorySize = instruction.GetBits(23, 2);
        if (!TryCreateGather(instruction, memorySize, elementSize, out var result))
            return Arm64Instruction.Undefined;

        SetVectorPlusImmediate(ref result, instruction, elementSize, memorySize);
        return result;
    }

    private static Arm64Instruction DisassembleNonTemporalGather(uint instruction, uint elementSize, bool isSigned)
    {
        var memorySize = instruction.GetBits(23, 2);
        if (!CanExtend(memorySize, elementSize, isSigned))
            return Arm64Instruction.Undefined;

        var result = CreateLoad(instruction, GetLoad(NonTemporalLoads, memorySize, isSigned), elementSize);
        SetVectorPlusScalar(ref result, instruction, elementSize);
        return result;
    }

    private static Arm64Instruction DisassembleQuadwordGather(uint instruction)
    {
        if (instruction.GetBits(23, 2) != 0)
            return Arm64Instruction.Undefined;

        var result = CreateLoad(instruction, Arm64Mnemonic.LD1Q, QuadwordSize);
        SetVectorPlusScalar(ref result, instruction, DoublewordSize);
        return result;
    }

    /// <summary>
    /// Gathers with a scalar base. The prefetches take the place of the scaled byte loads, which wouldn't scale anything.
    /// </summary>
    private static bool TryCreateGatherWithOffsets(uint instruction, uint elementSize, out Arm64Instruction result, out uint shift)
    {
        var memorySize = instruction.GetBits(23, 2);
        var isScaled = instruction.TestBit(21);

        if (isScaled && memorySize == 0)
        {
            shift = instruction.GetBits(13, 2);
            result = CreatePrefetch(instruction, shift);
            return !instruction.TestBit(4);
        }

        shift = isScaled ? memorySize : 0;
        return TryCreateGather(instruction, memorySize, elementSize, out result);
    }

    /// <summary>
    /// The gathers have a bit each for zero extension (14) and first-fault (13).
    /// </summary>
    private static bool TryCreateGather(uint instruction, uint memorySize, uint elementSize, out Arm64Instruction result)
    {
        var isSigned = !instruction.TestBit(14);
        if (!CanExtend(memorySize, elementSize, isSigned))
        {
            result = Arm64Instruction.Undefined;
            return false;
        }

        result = CreateLoad(instruction, GetLoad(instruction.TestBit(13) ? FirstFaultLoads : Loads, memorySize, isSigned), elementSize);
        return true;
    }

    #endregion

    #region Scatters

    private static Arm64Instruction DisassembleScatterWithExtendedOffsets(uint instruction)
    {
        var memorySize = instruction.GetBits(23, 2);
        var elementSize = instruction.TestBit(22) ? WordSize : DoublewordSize;
        var isScaled = instruction.TestBit(21);
        if (memorySize > elementSize || isScaled && memorySize == 0)
            return Arm64Instruction.Undefined;

        var result = CreateStore(instruction, Stores[memorySize], elementSize);
        SetScalarPlusExtendedVector(ref result, instruction, elementSize, instruction.TestBit(14), isScaled ? memorySize : 0);
        return result;
    }

    private static Arm64Instruction DisassembleScatterWith64BitOffsets(uint instruction)
    {
        var memorySize = instruction.GetBits(23, 2);
        var isScaled = instruction.TestBit(21);
        if (isScaled && memorySize == 0)
            return Arm64Instruction.Undefined;

        var result = CreateStore(instruction, Stores[memorySize], DoublewordSize);
        SetScalarPlus64BitVector(ref result, instruction, isScaled ? memorySize : 0);
        return result;
    }

    private static Arm64Instruction DisassembleScatterVectorPlusImmediate(uint instruction)
    {
        var memorySize = instruction.GetBits(23, 2);
        var elementSize = instruction.TestBit(21) ? WordSize : DoublewordSize;
        if (memorySize > elementSize)
            return Arm64Instruction.Undefined;

        var result = CreateStore(instruction, Stores[memorySize], elementSize);
        SetVectorPlusImmediate(ref result, instruction, elementSize, memorySize);
        return result;
    }

    /// <summary>
    /// STNT1 with a vector base, and ST1Q in the place of one of its unused element sizes.
    /// </summary>
    private static Arm64Instruction DisassembleNonTemporalScatter(uint instruction)
    {
        var memorySize = instruction.GetBits(23, 2);

        if (instruction.TestBit(21))
        {
            if (instruction.TestBit(22) || memorySize != 0)
                return Arm64Instruction.Undefined;

            var quadwordStore = CreateStore(instruction, Arm64Mnemonic.ST1Q, QuadwordSize);
            SetVectorPlusScalar(ref quadwordStore, instruction, DoublewordSize);
            return quadwordStore;
        }

        var elementSize = instruction.TestBit(22) ? WordSize : DoublewordSize;
        if (memorySize > elementSize)
            return Arm64Instruction.Undefined;

        var result = CreateStore(instruction, StructureStores[memorySize], elementSize);
        SetVectorPlusScalar(ref result, instruction, elementSize);
        return result;
    }

    #endregion

    #region Prefetches

    private static Arm64Instruction DisassemblePrefetchScalarPlusImmediate(uint instruction)
    {
        if (instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var result = CreatePrefetch(instruction, instruction.GetBits(13, 2));
        SetScalarPlusVectorLengths(ref result, instruction, instruction.GetSignedBits(16, 6));
        return result;
    }

    private static Arm64Instruction DisassemblePrefetchScalarPlusScalar(uint instruction)
    {
        if (instruction.TestBit(4) || HasNoIndexRegister(instruction))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(23, 2);
        var result = CreatePrefetch(instruction, size);
        SetScalarPlusScalar(ref result, instruction, size);
        return result;
    }

    private static Arm64Instruction DisassemblePrefetchVectorPlusImmediate(uint instruction, uint elementSize)
    {
        if (instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(23, 2);
        var result = CreatePrefetch(instruction, size);
        SetVectorPlusImmediate(ref result, instruction, elementSize, size);
        return result;
    }

    #endregion

    #region Data types

    /// <summary>
    /// Splits the data type of the contiguous and the broadcast loads. Its halves are the memory and the element size. Where the element would be the
    /// smaller one the load sign-extends, and both count down from a doubleword.
    /// </summary>
    /// <returns>Whether the load sign-extends.</returns>
    private static bool DecodeDataType(uint high, uint low, out uint memorySize, out uint elementSize)
    {
        var isSigned = low < high;
        memorySize = isSigned ? DoublewordSize - high : high;
        elementSize = isSigned ? DoublewordSize - low : low;
        return isSigned;
    }

    /// <summary>
    /// Data that already fills the element can't be sign-extended.
    /// </summary>
    private static bool CanExtend(uint memorySize, uint elementSize, bool isSigned) => isSigned ? memorySize < elementSize : memorySize <= elementSize;

    private static Arm64Mnemonic GetLoad(Arm64Mnemonic[] mnemonics, uint memorySize, bool isSigned) => mnemonics[isSigned ? memorySize + 4 : memorySize];

    #endregion

    #region Operands

    private static Arm64Instruction CreateLoad(uint instruction, Arm64Mnemonic mnemonic, uint elementSize, int registerCount = 1) =>
        CreateLoadOrStore(instruction, mnemonic, elementSize, registerCount, Arm64PredicateMode.Zeroing);

    private static Arm64Instruction CreateStore(uint instruction, Arm64Mnemonic mnemonic, uint elementSize, int registerCount = 1) =>
        CreateLoadOrStore(instruction, mnemonic, elementSize, registerCount, Arm64PredicateMode.None);

    private static Arm64Instruction CreateLoadOrStore(uint instruction, Arm64Mnemonic mnemonic, uint elementSize, int registerCount, Arm64PredicateMode predicateMode) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = Arm64Operand.FromRegisterList(instruction.GetZ(0), registerCount, Arm64SveUtils.ToArrangement(elementSize)),
        Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), predicateMode),
        Op2 = Arm64Operand.FromMemory(),
    };

    private static Arm64Instruction CreatePrefetch(uint instruction, uint size) => new()
    {
        Mnemonic = Prefetches[size],
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SvePrefetchOperation, instruction.GetBits(0, 4)),
        Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.None),
        Op2 = Arm64Operand.FromMemory(),
    };

    #endregion

    #region Addressing forms

    private static bool HasNoIndexRegister(uint instruction) => instruction.GetBits(16, 5) == 31;

    /// <summary>
    /// The two forms of the contiguous loads and stores: [Xn, Xm, LSL #size] and [Xn, #imm, MUL VL], where the immediate counts whole register lists.
    /// </summary>
    private static void SetContiguousAddress(ref Arm64Instruction result, uint instruction, bool hasImmediate, uint memorySize, int registerCount)
    {
        if (hasImmediate)
            SetScalarPlusVectorLengths(ref result, instruction, instruction.GetSignedBits(16, 4) * registerCount);
        else
            SetScalarPlusScalar(ref result, instruction, memorySize);
    }

    /// <summary>
    /// [Xn, #offset, MUL VL]
    /// </summary>
    private static void SetScalarPlusVectorLengths(ref Arm64Instruction result, uint instruction, int offset)
    {
        result.MemBase = instruction.GetXOrSp(5);
        result.MemOffset = offset;
        result.MemOffsetIsMultipliedByVectorLength = true;
    }

    /// <summary>
    /// [Xn, Xm, LSL #shift], or [Xn] when the index is the zero register
    /// </summary>
    private static void SetScalarPlusScalar(ref Arm64Instruction result, uint instruction, uint shift)
    {
        result.MemBase = instruction.GetXOrSp(5);
        if (HasNoIndexRegister(instruction))
            return;

        result.MemAddendReg = instruction.GetX(16);
        SetShift(ref result, shift);
    }

    /// <summary>
    /// [Xn, Zm.S, UXTW #shift], with .D for the lower halves of 64-bit elements
    /// </summary>
    private static void SetScalarPlusExtendedVector(ref Arm64Instruction result, uint instruction, uint elementSize, bool isSigned, uint shift)
    {
        result.MemBase = instruction.GetXOrSp(5);
        result.MemAddendReg = instruction.GetZ(16);
        result.MemAddendArrangement = Arm64SveUtils.ToArrangement(elementSize);
        result.MemExtendType = isSigned ? Arm64ExtendType.SXTW : Arm64ExtendType.UXTW;
        result.MemExtendOrShiftAmount = (int)shift;
    }

    /// <summary>
    /// [Xn, Zm.D, LSL #shift]
    /// </summary>
    private static void SetScalarPlus64BitVector(ref Arm64Instruction result, uint instruction, uint shift)
    {
        result.MemBase = instruction.GetXOrSp(5);
        result.MemAddendReg = instruction.GetZ(16);
        result.MemAddendArrangement = Arm64ArrangementSpecifier.D;
        SetShift(ref result, shift);
    }

    /// <summary>
    /// [Zn.S, #offset], where the immediate counts elements in memory
    /// </summary>
    private static void SetVectorPlusImmediate(ref Arm64Instruction result, uint instruction, uint elementSize, uint memorySize)
    {
        result.MemBase = instruction.GetZ(5);
        result.MemBaseArrangement = Arm64SveUtils.ToArrangement(elementSize);
        result.MemOffset = instruction.GetBits(16, 5) << (int)memorySize;
    }

    /// <summary>
    /// [Zn.S, Xm], or [Zn.S] when the offset is the zero register
    /// </summary>
    private static void SetVectorPlusScalar(ref Arm64Instruction result, uint instruction, uint elementSize)
    {
        result.MemBase = instruction.GetZ(5);
        result.MemBaseArrangement = Arm64SveUtils.ToArrangement(elementSize);
        if (!HasNoIndexRegister(instruction))
            result.MemAddendReg = instruction.GetX(16);
    }

    private static void SetShift(ref Arm64Instruction result, uint shift)
    {
        if (shift == 0)
            return;

        result.MemShiftType = Arm64ShiftType.LSL;
        result.MemExtendOrShiftAmount = (int)shift;
    }

    #endregion

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }
}
