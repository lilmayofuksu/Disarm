namespace Disarm.InternalDisassembly;

/// <summary>
/// The part of the SVE integer instructions that is governed by a predicate.
/// </summary>
internal static class Arm64SveIntegerPredicated
{
    public static Arm64Instruction Disassemble(uint instruction) => instruction.GetBits(13, 3) switch
    {
        0b000 => Binary(instruction),
        0b001 => ReductionOrMovePrefix(instruction),
        0b010 => MultiplyAdd(instruction, Arm64Mnemonic.MLA),
        0b011 => MultiplyAdd(instruction, Arm64Mnemonic.MLS),
        0b100 when instruction.TestBit(20) => ShiftByVector(instruction),
        0b100 => ShiftByImmediate(instruction),
        0b101 => Unary(instruction),
        0b110 => MultiplyAddToFactor(instruction, Arm64Mnemonic.MAD),
        _ => MultiplyAddToFactor(instruction, Arm64Mnemonic.MSB),
    };

    private static Arm64Operand GetPredicate(uint instruction, Arm64PredicateMode mode) => Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), mode);

    /// <summary>
    /// Creates an instruction whose first source is also the destination.
    /// </summary>
    private static Arm64Instruction CreateDestructive(uint instruction, Arm64Mnemonic mnemonic, uint size, Arm64Operand lastSource)
    {
        var destination = Arm64SveInteger.GetVector(instruction, 0, size);
        return Arm64SveInteger.Create(mnemonic, destination, GetPredicate(instruction, Arm64PredicateMode.Merging), destination, lastSource);
    }

    private static Arm64Instruction Binary(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var mnemonic = instruction.GetBits(16, 5) switch
        {
            0b00000 => Arm64Mnemonic.ADD,
            0b00001 => Arm64Mnemonic.SUB,
            0b00011 => Arm64Mnemonic.SUBR,
            0b00100 when size == 3 => Arm64Mnemonic.ADDPT,
            0b00101 when size == 3 => Arm64Mnemonic.SUBPT,
            0b01000 => Arm64Mnemonic.SMAX,
            0b01001 => Arm64Mnemonic.UMAX,
            0b01010 => Arm64Mnemonic.SMIN,
            0b01011 => Arm64Mnemonic.UMIN,
            0b01100 => Arm64Mnemonic.SABD,
            0b01101 => Arm64Mnemonic.UABD,
            0b10000 => Arm64Mnemonic.MUL,
            0b10010 => Arm64Mnemonic.SMULH,
            0b10011 => Arm64Mnemonic.UMULH,
            0b10100 when size >= 2 => Arm64Mnemonic.SDIV,
            0b10101 when size >= 2 => Arm64Mnemonic.UDIV,
            0b10110 when size >= 2 => Arm64Mnemonic.SDIVR,
            0b10111 when size >= 2 => Arm64Mnemonic.UDIVR,
            0b11000 => Arm64Mnemonic.ORR,
            0b11001 => Arm64Mnemonic.EOR,
            0b11010 => Arm64Mnemonic.AND,
            0b11011 => Arm64Mnemonic.BIC,
            _ => Arm64Mnemonic.INVALID,
        };

        return CreateDestructive(instruction, mnemonic, size, Arm64SveInteger.GetVector(instruction, 5, size));
    }

    private static Arm64Instruction ReductionOrMovePrefix(uint instruction)
    {
        var size = instruction.GetBits(22, 2);

        return instruction.GetBits(16, 5) switch
        {
            0b00000 when size != 3 => ReduceToScalar(instruction, Arm64Mnemonic.SADDV, 3),
            0b00001 => ReduceToScalar(instruction, Arm64Mnemonic.UADDV, 3),
            0b00101 => ReduceToVector(instruction, Arm64Mnemonic.ADDQV),
            0b01000 => ReduceToScalar(instruction, Arm64Mnemonic.SMAXV, size),
            0b01001 => ReduceToScalar(instruction, Arm64Mnemonic.UMAXV, size),
            0b01010 => ReduceToScalar(instruction, Arm64Mnemonic.SMINV, size),
            0b01011 => ReduceToScalar(instruction, Arm64Mnemonic.UMINV, size),
            0b01100 => ReduceToVector(instruction, Arm64Mnemonic.SMAXQV),
            0b01101 => ReduceToVector(instruction, Arm64Mnemonic.UMAXQV),
            0b01110 => ReduceToVector(instruction, Arm64Mnemonic.SMINQV),
            0b01111 => ReduceToVector(instruction, Arm64Mnemonic.UMINQV),
            0b10000 => MovePrefix(instruction, Arm64PredicateMode.Zeroing),
            0b10001 => MovePrefix(instruction, Arm64PredicateMode.Merging),
            0b11000 => ReduceToScalar(instruction, Arm64Mnemonic.ORV, size),
            0b11001 => ReduceToScalar(instruction, Arm64Mnemonic.EORV, size),
            0b11010 => ReduceToScalar(instruction, Arm64Mnemonic.ANDV, size),
            0b11100 => ReduceToVector(instruction, Arm64Mnemonic.ORQV),
            0b11101 => ReduceToVector(instruction, Arm64Mnemonic.EORQV),
            0b11110 => ReduceToVector(instruction, Arm64Mnemonic.ANDQV),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction ReduceToScalar(uint instruction, Arm64Mnemonic mnemonic, uint resultSize) => Arm64SveInteger.Create(
        mnemonic,
        Arm64Operand.FromRegister(Arm64SveUtils.ToScalarRegister(instruction.GetBits(0, 5), resultSize)),
        GetPredicate(instruction, Arm64PredicateMode.None),
        Arm64SveInteger.GetVector(instruction, 5, instruction.GetBits(22, 2)));

    /// <summary>
    /// Reduces the elements at the same position of every 128-bit segment, into an Advanced SIMD register.
    /// </summary>
    private static Arm64Instruction ReduceToVector(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        var arrangement = size switch
        {
            0 => Arm64ArrangementSpecifier.SixteenB,
            1 => Arm64ArrangementSpecifier.EightH,
            2 => Arm64ArrangementSpecifier.FourS,
            _ => Arm64ArrangementSpecifier.TwoD,
        };

        return Arm64SveInteger.Create(
            mnemonic,
            Arm64Operand.FromRegister(Arm64Register.V0 + (int)instruction.GetBits(0, 5), arrangement),
            GetPredicate(instruction, Arm64PredicateMode.None),
            Arm64SveInteger.GetVector(instruction, 5, size));
    }

    private static Arm64Instruction MovePrefix(uint instruction, Arm64PredicateMode mode)
    {
        var size = instruction.GetBits(22, 2);
        return Arm64SveInteger.Create(
            Arm64Mnemonic.MOVPRFX,
            Arm64SveInteger.GetVector(instruction, 0, size),
            GetPredicate(instruction, mode),
            Arm64SveInteger.GetVector(instruction, 5, size));
    }

    /// <summary>
    /// MLA and MLS overwrite the addend.
    /// </summary>
    private static Arm64Instruction MultiplyAdd(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        return Arm64SveInteger.Create(
            mnemonic,
            Arm64SveInteger.GetVector(instruction, 0, size),
            GetPredicate(instruction, Arm64PredicateMode.Merging),
            Arm64SveInteger.GetVector(instruction, 5, size),
            Arm64SveInteger.GetVector(instruction, 16, size));
    }

    /// <summary>
    /// MAD and MSB overwrite the first factor. The addend comes last, but is encoded where MLA and MLS have a factor.
    /// </summary>
    private static Arm64Instruction MultiplyAddToFactor(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        return Arm64SveInteger.Create(
            mnemonic,
            Arm64SveInteger.GetVector(instruction, 0, size),
            GetPredicate(instruction, Arm64PredicateMode.Merging),
            Arm64SveInteger.GetVector(instruction, 16, size),
            Arm64SveInteger.GetVector(instruction, 5, size));
    }

    private static Arm64Instruction ShiftByImmediate(uint instruction)
    {
        var (mnemonic, isLeftShift) = instruction.GetBits(16, 4) switch
        {
            0b0000 => (Arm64Mnemonic.ASR, false),
            0b0001 => (Arm64Mnemonic.LSR, false),
            0b0011 => (Arm64Mnemonic.LSL, true),
            0b0100 => (Arm64Mnemonic.ASRD, false),
            0b0110 => (Arm64Mnemonic.SQSHL, true),
            0b0111 => (Arm64Mnemonic.UQSHL, true),
            0b1100 => (Arm64Mnemonic.SRSHR, false),
            0b1101 => (Arm64Mnemonic.URSHR, false),
            0b1111 => (Arm64Mnemonic.SQSHLU, true),
            _ => (Arm64Mnemonic.INVALID, false),
        };

        var tsz = instruction.GetBits(22, 2) << 2 | instruction.GetBits(8, 2);
        if (!Arm64SveUtils.TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        var imm3 = instruction.GetBits(5, 3);
        var amount = isLeftShift ? Arm64SveUtils.GetLeftShiftAmount(tsz, imm3, size) : Arm64SveUtils.GetRightShiftAmount(tsz, imm3, size);
        return CreateDestructive(instruction, mnemonic, size, amount);
    }

    private static Arm64Instruction ShiftByVector(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var isWide = instruction.TestBit(19);

        //The wide forms shift by doubleword elements, so they have no doubleword or reversed variants
        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.ASR,
            0b001 => Arm64Mnemonic.LSR,
            0b011 => Arm64Mnemonic.LSL,
            0b100 when !isWide => Arm64Mnemonic.ASRR,
            0b101 when !isWide => Arm64Mnemonic.LSRR,
            0b111 when !isWide => Arm64Mnemonic.LSLR,
            _ => Arm64Mnemonic.INVALID,
        };

        if (isWide && size == 3)
            return Arm64Instruction.Undefined;

        return CreateDestructive(instruction, mnemonic, size, Arm64SveInteger.GetVector(instruction, 5, isWide ? 3 : size));
    }

    private static Arm64Instruction Unary(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var mode = instruction.TestBit(20) ? Arm64PredicateMode.Merging : Arm64PredicateMode.Zeroing;
        var mnemonic = instruction.GetBits(16, 4) switch
        {
            0b0000 when size >= 1 => Arm64Mnemonic.SXTB,
            0b0001 when size >= 1 => Arm64Mnemonic.UXTB,
            0b0010 when size >= 2 => Arm64Mnemonic.SXTH,
            0b0011 when size >= 2 => Arm64Mnemonic.UXTH,
            0b0100 when size == 3 => Arm64Mnemonic.SXTW,
            0b0101 when size == 3 => Arm64Mnemonic.UXTW,
            0b0110 => Arm64Mnemonic.ABS,
            0b0111 => Arm64Mnemonic.NEG,
            0b1000 => Arm64Mnemonic.CLS,
            0b1001 => Arm64Mnemonic.CLZ,
            0b1010 => Arm64Mnemonic.CNT,
            0b1011 => Arm64Mnemonic.CNOT,
            0b1100 when size >= 1 => Arm64Mnemonic.FABS,
            0b1101 when size >= 1 => Arm64Mnemonic.FNEG,
            0b1110 => Arm64Mnemonic.NOT,
            _ => Arm64Mnemonic.INVALID,
        };

        return Arm64SveInteger.Create(
            mnemonic,
            Arm64SveInteger.GetVector(instruction, 0, size),
            GetPredicate(instruction, mode),
            Arm64SveInteger.GetVector(instruction, 5, size));
    }
}
