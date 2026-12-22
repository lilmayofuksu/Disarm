namespace Disarm.InternalDisassembly;

/// <summary>
/// SME loads and stores: vector groups governed by a predicate-as-counter, slices of ZA tiles, vectors of ZA and ZT0.
/// </summary>
internal static class Arm64SmeMemory
{
    /// <summary>
    /// Top bytes 0xA0 (consecutive vectors) and 0xA1 (strided vectors) with bit 23 clear.
    /// </summary>
    public static Arm64Instruction DisassembleMultiVector(uint instruction)
    {
        var isStrided = instruction.TestBit(24);
        var hasImmediateOffset = instruction.TestBit(22);
        var isStore = instruction.TestBit(21);
        var count = instruction.TestBit(15) ? 4 : 2;
        var size = instruction.GetBits(13, 2);

        if (hasImmediateOffset && instruction.TestBit(20))
            return Arm64Instruction.Undefined;

        //The non-temporal bit takes the place of the lowest bit of the first register that is always clear
        var nonTemporalBit = isStrided ? 3 : 0;
        var firstVector = instruction.GetBits(0, 5) & ~(1u << nonTemporalBit);
        if (isStrided ? firstVector % 16 >= 16 / count : firstVector % count != 0)
            return Arm64Instruction.Undefined;

        var governingPredicate = Arm64Register.PN8 + (int)instruction.GetBits(10, 3);
        var result = new Arm64Instruction
        {
            Mnemonic = GetMultiVectorMnemonic(size, isStore, instruction.TestBit(nonTemporalBit)),
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)firstVector, count, Arm64SveUtils.ToArrangement(size), isStrided ? 16 / count : 1),
            Op1 = Arm64Operand.FromPredicate(governingPredicate, isStore ? Arm64PredicateMode.None : Arm64PredicateMode.Zeroing),
            Op2 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };

        if (hasImmediateOffset)
        {
            result.MemOffset = instruction.GetSignedBits(16, 4) * count;
            result.MemOffsetIsMultipliedByVectorLength = true;
        }
        else
            SetRegisterOffset(ref result, instruction.GetX(16), size);

        return result;
    }

    /// <summary>
    /// Top bytes 0xE0 and 0xE1.
    /// </summary>
    public static Arm64Instruction DisassembleArray(uint instruction)
    {
        if (!instruction.TestBit(24))
            return DisassembleSlice(instruction, instruction.GetBits(22, 2));

        return instruction.GetBits(22, 2) switch
        {
            0b00 => DisassembleWholeRegister(instruction),
            0b11 => DisassembleSlice(instruction, 4),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleSlice(uint instruction, uint size)
    {
        if (instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var isStore = instruction.TestBit(21);
        var result = new Arm64Instruction
        {
            Mnemonic = size switch
            {
                0 => isStore ? Arm64Mnemonic.ST1B : Arm64Mnemonic.LD1B,
                1 => isStore ? Arm64Mnemonic.ST1H : Arm64Mnemonic.LD1H,
                2 => isStore ? Arm64Mnemonic.ST1W : Arm64Mnemonic.LD1W,
                3 => isStore ? Arm64Mnemonic.ST1D : Arm64Mnemonic.LD1D,
                _ => isStore ? Arm64Mnemonic.ST1Q : Arm64Mnemonic.LD1Q,
            },
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64SmeOperands.FromSlice(instruction, instruction.GetBits(0, 4), size) with { RegisterCount = 1 },
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), isStore ? Arm64PredicateMode.None : Arm64PredicateMode.Zeroing),
            Op2 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };

        //XZR is the default for the offset register here, so it isn't written
        var offsetRegister = instruction.GetX(16);
        if (offsetRegister != Arm64Register.XZR)
            SetRegisterOffset(ref result, offsetRegister, size);

        return result;
    }

    /// <summary>
    /// LDR and STR of a vector of ZA, or of ZT0.
    /// </summary>
    private static Arm64Instruction DisassembleWholeRegister(uint instruction)
    {
        var mnemonic = instruction.TestBit(21) ? Arm64Mnemonic.STR : Arm64Mnemonic.LDR;

        if ((instruction & 0x001FFC1F) == 0x001F8000)
        {
            return new()
            {
                Mnemonic = mnemonic,
                MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
                Op0 = Arm64Operand.FromRegister(Arm64Register.ZT0),
                Op1 = Arm64Operand.FromMemory(),
                MemBase = instruction.GetXOrSp(5),
            };
        }

        if ((instruction & 0x001F9C10) != 0)
            return Arm64Instruction.Undefined;

        //The same offset is added to the vector number and, in vectors, to the address
        var offset = instruction.GetBits(0, 4);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = new()
            {
                Kind = Arm64OperandKind.Slice,
                Register = Arm64Register.ZA,
                IndexRegister = Arm64SmeOperands.GetSliceIndexRegister(instruction),
                Immediate = offset,
                SliceCount = 1,
            },
            Op1 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
            MemOffset = offset,
            MemOffsetIsMultipliedByVectorLength = true,
        };
    }

    private static void SetRegisterOffset(ref Arm64Instruction instruction, Arm64Register register, uint size)
    {
        instruction.MemAddendReg = register;
        if (size == 0)
            return;

        instruction.MemShiftType = Arm64ShiftType.LSL;
        instruction.MemExtendOrShiftAmount = (int)size;
    }

    private static Arm64Mnemonic GetMultiVectorMnemonic(uint size, bool isStore, bool isNonTemporal) => size switch
    {
        0 => isNonTemporal
            ? isStore ? Arm64Mnemonic.STNT1B : Arm64Mnemonic.LDNT1B
            : isStore ? Arm64Mnemonic.ST1B : Arm64Mnemonic.LD1B,
        1 => isNonTemporal
            ? isStore ? Arm64Mnemonic.STNT1H : Arm64Mnemonic.LDNT1H
            : isStore ? Arm64Mnemonic.ST1H : Arm64Mnemonic.LD1H,
        2 => isNonTemporal
            ? isStore ? Arm64Mnemonic.STNT1W : Arm64Mnemonic.LDNT1W
            : isStore ? Arm64Mnemonic.ST1W : Arm64Mnemonic.LD1W,
        _ => isNonTemporal
            ? isStore ? Arm64Mnemonic.STNT1D : Arm64Mnemonic.LDNT1D
            : isStore ? Arm64Mnemonic.ST1D : Arm64Mnemonic.LD1D,
    };
}
