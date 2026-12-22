namespace Disarm.InternalDisassembly;

/// <summary>
/// The SVE instructions of <see cref="Arm64SvePredicate"/> that count active elements or work with an immediate.
/// </summary>
internal static class Arm64SvePredicateArithmetic
{
    //Indexed by bits 18 to 16
    private static readonly Arm64Mnemonic[] AddSubtractMnemonics =
    {
        Arm64Mnemonic.ADD, Arm64Mnemonic.SUB, Arm64Mnemonic.INVALID, Arm64Mnemonic.SUBR,
        Arm64Mnemonic.SQADD, Arm64Mnemonic.UQADD, Arm64Mnemonic.SQSUB, Arm64Mnemonic.UQSUB,
    };

    //Indexed by bits 18 to 16
    private static readonly Arm64Mnemonic[] MinimumMaximumMnemonics =
    {
        Arm64Mnemonic.SMAX, Arm64Mnemonic.UMAX, Arm64Mnemonic.SMIN, Arm64Mnemonic.UMIN,
        Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
    };

    //Indexed by bits 18 to 16
    private static readonly Arm64Mnemonic[] IncrementMnemonics =
    {
        Arm64Mnemonic.SQINCP, Arm64Mnemonic.UQINCP, Arm64Mnemonic.SQDECP, Arm64Mnemonic.UQDECP,
        Arm64Mnemonic.INCP, Arm64Mnemonic.DECP, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
    };

    /// <summary>
    /// CNTP, FIRSTP, LASTP, increments and decrements by the count, WRFFR and SETFFR
    /// </summary>
    public static Arm64Instruction DisassembleCount(uint instruction)
    {
        if (instruction.TestBit(20))
            return Arm64Instruction.Undefined;

        if (!instruction.TestBit(19))
            return DisassembleElementCountOrPosition(instruction);

        return instruction.GetBits(11, 3) switch
        {
            0b000 => DisassembleVectorIncrement(instruction),
            0b001 => DisassembleScalarIncrement(instruction),
            0b010 => DisassembleFirstFaultRegisterWrite(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    public static Arm64Instruction DisassembleImmediate(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var operation = instruction.GetBits(16, 3);
        var isShifted = instruction.TestBit(13);

        switch (instruction.GetBits(19, 2))
        {
            case 0b00 when !isShifted || size != 0b00:
                return CreateImmediateArithmetic(instruction, AddSubtractMnemonics[operation], GetShiftedImmediate(instruction.GetBits(5, 8), isShifted));

            case 0b01 when !isShifted:
            {
                var isUnsigned = instruction.TestBit(16);
                return CreateImmediateArithmetic(instruction, MinimumMaximumMnemonics[operation], Arm64Operand.FromImmediate(isUnsigned ? instruction.GetBits(5, 8) : instruction.GetSignedBits(5, 8)));
            }

            case 0b10 when !isShifted && operation == 0b000:
                return CreateImmediateArithmetic(instruction, Arm64Mnemonic.MUL, Arm64Operand.FromImmediate(instruction.GetSignedBits(5, 8)));

            case 0b11 when operation == 0b000 && (!isShifted || size != 0b00):
                return new()
                {
                    Mnemonic = Arm64Mnemonic.DUP,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetSizedVector(instruction),
                    Op1 = GetDuplicatedImmediate(instruction, isShifted),
                };

            case 0b11 when operation == 0b001 && !isShifted && size != 0b00:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.FDUP,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetSizedVector(instruction),
                    //The 8 bits expand to the same value in every precision
                    Op1 = Arm64Operand.FromFloatingPointImmediate(Arm64CommonUtils.DecodeFPImm(instruction.GetBits(5, 8))),
                };

            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassembleElementCountOrPosition(uint instruction)
    {
        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.CNTP,
            0b001 => Arm64Mnemonic.FIRSTP,
            0b010 => Arm64Mnemonic.LASTP,
            _ => Arm64Mnemonic.INVALID,
        };
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var result = new Arm64Instruction
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
        };

        if (!instruction.TestBit(9))
        {
            result.Op1 = Arm64Operand.FromRegister(instruction.GetPredicate(10, 4));
            result.Op2 = GetSizedPredicate(instruction);
            return result;
        }

        //Only CNTP takes a predicate-as-counter
        if (mnemonic != Arm64Mnemonic.CNTP || instruction.GetBits(11, 3) != 0b000)
            return Arm64Instruction.Undefined;

        result.Op1 = Arm64Operand.FromRegister(Arm64Register.PN0 + (int)instruction.GetBits(5, 4), Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2)));
        result.Op2 = Arm64SvePredicate.GetVectorLengthMultiplier(instruction, 10);
        return result;
    }

    private static Arm64Instruction DisassembleVectorIncrement(uint instruction)
    {
        var mnemonic = IncrementMnemonics[instruction.GetBits(16, 3)];
        if (mnemonic == Arm64Mnemonic.INVALID || instruction.GetBits(9, 2) != 0b00 || instruction.GetBits(22, 2) == 0b00)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetSizedVector(instruction),
            Op1 = GetSizedPredicate(instruction),
        };
    }

    private static Arm64Instruction DisassembleScalarIncrement(uint instruction)
    {
        var mnemonic = IncrementMnemonics[instruction.GetBits(16, 3)];
        var isSaturating = !instruction.TestBit(18);
        var saturatesTo64Bits = instruction.TestBit(10);
        if (mnemonic == Arm64Mnemonic.INVALID || instruction.TestBit(9) || !isSaturating && saturatesTo64Bits)
            return Arm64Instruction.Undefined;

        var result = new Arm64Instruction
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
            Op1 = GetSizedPredicate(instruction),
        };

        //A signed 32-bit result is extended to all of the X register, so that one names both
        if (isSaturating && !saturatesTo64Bits)
        {
            var isUnsigned = instruction.TestBit(16);
            if (isUnsigned)
                result.Op0 = Arm64Operand.FromRegister(instruction.GetW(0));
            else
                result.Op2 = Arm64Operand.FromRegister(instruction.GetW(0));
        }

        return result;
    }

    private static Arm64Instruction DisassembleFirstFaultRegisterWrite(uint instruction)
    {
        if (instruction.GetBits(22, 2) != 0b00 || instruction.GetBits(9, 2) != 0b00 || instruction.GetBits(0, 5) != 0)
            return Arm64Instruction.Undefined;

        switch (instruction.GetBits(16, 3))
        {
            case 0b000:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.WRFFR,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(5, 4), Arm64ArrangementSpecifier.B),
                };

            case 0b100 when instruction.GetBits(5, 4) == 0:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.SETFFR,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                };

            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction CreateImmediateArithmetic(uint instruction, Arm64Mnemonic mnemonic, Arm64Operand immediate)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetSizedVector(instruction),
            Op1 = GetSizedVector(instruction),
            Op2 = immediate,
        };
    }

    /// <summary>
    /// The value that is used, as the shift only has to be written out for 0.
    /// </summary>
    private static Arm64Operand GetShiftedImmediate(long value, bool isShifted) =>
        isShifted && value == 0 ? Arm64Operand.FromShiftedImmediate(0, Arm64ShiftType.LSL, 8) : Arm64Operand.FromImmediate(isShifted ? value * 256 : value);

    /// <summary>
    /// The signed value cut off to the bits of an element, which is how it's written: -1 is 0xFF for bytes.
    /// </summary>
    private static Arm64Operand GetDuplicatedImmediate(uint instruction, bool isShifted)
    {
        var immediate = GetShiftedImmediate(instruction.GetSignedBits(5, 8), isShifted);
        var unusedBits = 64 - (8 << (int)instruction.GetBits(22, 2));
        immediate.Immediate = (long)((ulong)immediate.Immediate << unusedBits >> unusedBits);
        return immediate;
    }

    private static Arm64Operand GetSizedVector(uint instruction) =>
        Arm64Operand.FromRegister(instruction.GetZ(0), Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2)));

    private static Arm64Operand GetSizedPredicate(uint instruction) =>
        Arm64Operand.FromRegister(instruction.GetPredicate(5, 4), Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2)));
}
