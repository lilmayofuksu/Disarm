namespace Disarm.InternalDisassembly;

/// <summary>
/// Scalar floating-point instructions, and the conversions between floating-point numbers and integers in general or vector registers.
/// </summary>
internal static class Arm64FloatingPoint
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        //S is reserved in the whole family
        if (instruction.TestBit(29))
            return Arm64Instruction.Undefined;

        var isThreeSource = instruction.TestBit(24);

        if (!isThreeSource && !instruction.TestBit(21))
            return ConversionToAndFromFixedPoint(instruction);

        if (!isThreeSource && instruction.GetBits(10, 6) == 0)
            return ConversionToAndFromInteger(instruction);

        //Everything else only works on floating-point registers, so there is no size of a general register in bit 31
        var firstRegister = GetFirstRegister(instruction.GetBits(22, 2));
        if (instruction.TestBit(31) || firstRegister == Arm64Register.INVALID)
            return Arm64Instruction.Undefined;

        if (isThreeSource)
            return DataProcessingThreeSource(instruction, firstRegister);

        switch (instruction.GetBits(10, 2))
        {
            case 0b01:
                return ConditionalCompare(instruction, firstRegister);
            case 0b10:
                return DataProcessingTwoSource(instruction, firstRegister);
            case 0b11:
                return ConditionalSelect(instruction, firstRegister);
        }

        //The lowest set bit from bit 12 on tells the others apart
        if (instruction.TestBit(12))
            return Immediate(instruction, firstRegister);

        if (instruction.TestBit(13))
            return Compare(instruction, firstRegister);

        if (instruction.TestBit(14))
            return DataProcessingOneSource(instruction, firstRegister);

        return Arm64Instruction.Undefined;
    }

    /// <summary>
    /// Gets register 0 of the precision that a ptype field, or the opc field of FCVT, stands for.
    /// </summary>
    private static Arm64Register GetFirstRegister(uint type) => type switch
    {
        0b00 => Arm64Register.S0,
        0b01 => Arm64Register.D0,
        0b11 => Arm64Register.H0,
        _ => Arm64Register.INVALID,
    };

    private static Arm64Instruction ConversionToAndFromFixedPoint(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var firstRegister = GetFirstRegister(instruction.GetBits(22, 2));
        var scale = instruction.GetBits(10, 6);

        //A 32-bit register has no more than 32 fractional bits
        if (firstRegister == Arm64Register.INVALID || !is64Bit && scale < 32)
            return Arm64Instruction.Undefined;

        //rmode:opcode
        var mnemonic = instruction.GetBits(16, 5) switch
        {
            0b00_010 => Arm64Mnemonic.SCVTF,
            0b00_011 => Arm64Mnemonic.UCVTF,
            0b11_000 => Arm64Mnemonic.FCVTZS,
            0b11_001 => Arm64Mnemonic.FCVTZU,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var isToFloatingPoint = mnemonic is Arm64Mnemonic.SCVTF or Arm64Mnemonic.UCVTF;
        return CreateConversion(instruction, mnemonic, GetFirstGeneralRegister(is64Bit), firstRegister, isToFloatingPoint) with { Op2 = Arm64Operand.FromImmediate(64 - scale) };
    }

    private static Arm64Instruction ConversionToAndFromInteger(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var type = instruction.GetBits(22, 2);
        var roundingModeAndOpcode = instruction.GetBits(16, 5);

        if (type == 0b10)
            return MoveToAndFromTopHalf(instruction);

        //The rounding modes are to nearest with ties to even (N), towards positive infinity (P), towards negative infinity (M) and towards zero (Z).
        //To nearest with ties away from zero (A) has opcodes of its own.
        var mnemonic = roundingModeAndOpcode switch
        {
            0b00_000 => Arm64Mnemonic.FCVTNS,
            0b00_001 => Arm64Mnemonic.FCVTNU,
            0b00_010 => Arm64Mnemonic.SCVTF,
            0b00_011 => Arm64Mnemonic.UCVTF,
            0b00_100 => Arm64Mnemonic.FCVTAS,
            0b00_101 => Arm64Mnemonic.FCVTAU,
            //A move keeps the bits, so both registers have the same size. Only half precision fits in either general register.
            0b00_110 or 0b00_111 when type == 0b11 || type == (is64Bit ? 0b01u : 0b00u) => Arm64Mnemonic.FMOV,
            0b01_000 => Arm64Mnemonic.FCVTPS,
            0b01_001 => Arm64Mnemonic.FCVTPU,
            0b10_000 => Arm64Mnemonic.FCVTMS,
            0b10_001 => Arm64Mnemonic.FCVTMU,
            0b11_000 => Arm64Mnemonic.FCVTZS,
            0b11_001 => Arm64Mnemonic.FCVTZU,
            0b11_110 when type == 0b01 && !is64Bit => Arm64Mnemonic.FJCVTZS,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return ConversionToAndFromIntegerInVectorRegister(instruction, type, roundingModeAndOpcode);

        var isToFloatingPoint = roundingModeAndOpcode is 0b00_010 or 0b00_011 or 0b00_111;
        return CreateConversion(instruction, mnemonic, GetFirstGeneralRegister(is64Bit), GetFirstRegister(type), isToFloatingPoint);
    }

    /// <summary>
    /// The conversions that keep the integer in a vector register as well, with opcodes that the ones with a general register leave free.
    /// </summary>
    private static Arm64Instruction ConversionToAndFromIntegerInVectorRegister(uint instruction, uint type, uint roundingModeAndOpcode)
    {
        var mnemonic = roundingModeAndOpcode switch
        {
            0b01_010 => Arm64Mnemonic.FCVTNS,
            0b01_011 => Arm64Mnemonic.FCVTNU,
            0b10_010 => Arm64Mnemonic.FCVTPS,
            0b10_011 => Arm64Mnemonic.FCVTPU,
            0b10_100 => Arm64Mnemonic.FCVTMS,
            0b10_101 => Arm64Mnemonic.FCVTMU,
            0b10_110 => Arm64Mnemonic.FCVTZS,
            0b10_111 => Arm64Mnemonic.FCVTZU,
            0b11_010 => Arm64Mnemonic.FCVTAS,
            0b11_011 => Arm64Mnemonic.FCVTAU,
            0b11_100 => Arm64Mnemonic.SCVTF,
            0b11_101 => Arm64Mnemonic.UCVTF,
            _ => Arm64Mnemonic.INVALID,
        };

        //Between registers of the same size it's a scalar Advanced SIMD instruction
        var firstIntegerRegister = instruction.TestBit(31) ? Arm64Register.D0 : Arm64Register.S0;
        var firstFloatingPointRegister = GetFirstRegister(type);
        if (mnemonic == Arm64Mnemonic.INVALID || firstIntegerRegister == firstFloatingPointRegister)
            return Arm64Instruction.Undefined;

        var isToFloatingPoint = mnemonic is Arm64Mnemonic.SCVTF or Arm64Mnemonic.UCVTF;
        return CreateConversion(instruction, mnemonic, firstIntegerRegister, firstFloatingPointRegister, isToFloatingPoint);
    }

    private static Arm64Register GetFirstGeneralRegister(bool is64Bit) => is64Bit ? Arm64Register.X0 : Arm64Register.W0;

    private static Arm64Instruction CreateConversion(uint instruction, Arm64Mnemonic mnemonic, Arm64Register firstIntegerRegister, Arm64Register firstFloatingPointRegister, bool isToFloatingPoint)
    {
        var firstDestination = isToFloatingPoint ? firstFloatingPointRegister : firstIntegerRegister;
        var firstSource = isToFloatingPoint ? firstIntegerRegister : firstFloatingPointRegister;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion,
            Op0 = GetRegister(instruction, 0, firstDestination),
            Op1 = GetRegister(instruction, 5, firstSource),
        };
    }

    /// <summary>
    /// FMOV between a 64-bit general register and the top half of a vector register.
    /// </summary>
    private static Arm64Instruction MoveToAndFromTopHalf(uint instruction)
    {
        var roundingModeAndOpcode = instruction.GetBits(16, 5);
        if (!instruction.TestBit(31) || roundingModeAndOpcode is not (0b01_110 or 0b01_111))
            return Arm64Instruction.Undefined;

        var isToVector = roundingModeAndOpcode == 0b01_111;
        var vectorRegister = Arm64Register.V0 + (int)instruction.GetBits(isToVector ? 0 : 5, 5);
        var topHalf = new Arm64Operand
        {
            Kind = Arm64OperandKind.VectorRegisterElement,
            Register = vectorRegister,
            VectorElement = new(Arm64VectorElementWidth.D, 1),
        };
        var generalRegister = Arm64Operand.FromRegister(instruction.GetX(isToVector ? 5 : 0));

        return new()
        {
            Mnemonic = Arm64Mnemonic.FMOV,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion,
            Op0 = isToVector ? topHalf : generalRegister,
            Op1 = isToVector ? generalRegister : topHalf,
        };
    }

    private static Arm64Instruction DataProcessingOneSource(uint instruction, Arm64Register firstRegister)
    {
        var opcode = instruction.GetBits(15, 6);
        if (opcode.TestPattern(0b111100, 0b000100))
            return ConversionOfPrecision(instruction, firstRegister);

        var hasHalfPrecision = opcode < 0b010000;
        if (firstRegister == Arm64Register.H0 && !hasHalfPrecision)
            return Arm64Instruction.Undefined;

        var mnemonic = opcode switch
        {
            0b000000 => Arm64Mnemonic.FMOV,
            0b000001 => Arm64Mnemonic.FABS,
            0b000010 => Arm64Mnemonic.FNEG,
            0b000011 => Arm64Mnemonic.FSQRT,
            0b001000 => Arm64Mnemonic.FRINTN,
            0b001001 => Arm64Mnemonic.FRINTP,
            0b001010 => Arm64Mnemonic.FRINTM,
            0b001011 => Arm64Mnemonic.FRINTZ,
            0b001100 => Arm64Mnemonic.FRINTA,
            0b001110 => Arm64Mnemonic.FRINTX,
            0b001111 => Arm64Mnemonic.FRINTI,
            0b010000 => Arm64Mnemonic.FRINT32Z,
            0b010001 => Arm64Mnemonic.FRINT32X,
            0b010010 => Arm64Mnemonic.FRINT64Z,
            0b010011 => Arm64Mnemonic.FRINT64X,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = mnemonic is Arm64Mnemonic.FABS or Arm64Mnemonic.FNEG or Arm64Mnemonic.FSQRT
                ? Arm64MnemonicCategory.FloatingPointMath
                : Arm64MnemonicCategory.FloatingPointDataProcessing,
            Op0 = GetRegister(instruction, 0, firstRegister),
            Op1 = GetRegister(instruction, 5, firstRegister),
        };
    }

    private static Arm64Instruction ConversionOfPrecision(uint instruction, Arm64Register firstSource)
    {
        var mnemonic = Arm64Mnemonic.FCVT;
        var firstDestination = GetFirstRegister(instruction.GetBits(15, 2));

        //The precision that isn't allocated anywhere else stands for BF16 here, with double precision as the type of its single-precision source
        if (firstDestination == Arm64Register.INVALID)
        {
            if (firstSource != Arm64Register.D0)
                return Arm64Instruction.Undefined;

            mnemonic = Arm64Mnemonic.BFCVT;
            firstDestination = Arm64Register.H0;
            firstSource = Arm64Register.S0;
        }

        if (firstDestination == firstSource)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion,
            Op0 = GetRegister(instruction, 0, firstDestination),
            Op1 = GetRegister(instruction, 5, firstSource),
        };
    }

    private static Arm64Instruction DataProcessingTwoSource(uint instruction, Arm64Register firstRegister)
    {
        var mnemonic = instruction.GetBits(12, 4) switch
        {
            0b0000 => Arm64Mnemonic.FMUL,
            0b0001 => Arm64Mnemonic.FDIV,
            0b0010 => Arm64Mnemonic.FADD,
            0b0011 => Arm64Mnemonic.FSUB,
            0b0100 => Arm64Mnemonic.FMAX,
            0b0101 => Arm64Mnemonic.FMIN,
            0b0110 => Arm64Mnemonic.FMAXNM,
            0b0111 => Arm64Mnemonic.FMINNM,
            0b1000 => Arm64Mnemonic.FNMUL,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointMath,
            Op0 = GetRegister(instruction, 0, firstRegister),
            Op1 = GetRegister(instruction, 5, firstRegister),
            Op2 = GetRegister(instruction, 16, firstRegister),
        };
    }

    private static Arm64Instruction DataProcessingThreeSource(uint instruction, Arm64Register firstRegister)
    {
        var isNegated = instruction.TestBit(21);
        var isSubtraction = instruction.TestBit(15);

        return new()
        {
            Mnemonic = isNegated
                ? isSubtraction ? Arm64Mnemonic.FNMSUB : Arm64Mnemonic.FNMADD
                : isSubtraction ? Arm64Mnemonic.FMSUB : Arm64Mnemonic.FMADD,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointMath,
            Op0 = GetRegister(instruction, 0, firstRegister),
            Op1 = GetRegister(instruction, 5, firstRegister),
            Op2 = GetRegister(instruction, 16, firstRegister),
            Op3 = GetRegister(instruction, 10, firstRegister),
        };
    }

    private static Arm64Instruction Compare(uint instruction, Arm64Register firstRegister)
    {
        var isWithZero = instruction.TestBit(3);

        //op and the low bits of opcode2 are reserved
        if (instruction.GetBits(14, 2) != 0 || instruction.GetBits(0, 3) != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = instruction.TestBit(4) ? Arm64Mnemonic.FCMPE : Arm64Mnemonic.FCMP,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointComparison,
            Op0 = GetRegister(instruction, 5, firstRegister),
            Op1 = isWithZero ? Arm64Operand.FromFloatingPointImmediate(0) : GetRegister(instruction, 16, firstRegister),
        };
    }

    private static Arm64Instruction Immediate(uint instruction, Arm64Register firstRegister)
    {
        //imm5 is reserved
        if (instruction.GetBits(5, 5) != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.FMOV,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointDataProcessing,
            Op0 = GetRegister(instruction, 0, firstRegister),
            Op1 = Arm64Operand.FromFloatingPointImmediate(Arm64CommonUtils.DecodeFPImm(instruction.GetBits(13, 8))),
        };
    }

    private static Arm64Instruction ConditionalCompare(uint instruction, Arm64Register firstRegister) => new()
    {
        Mnemonic = instruction.TestBit(4) ? Arm64Mnemonic.FCCMPE : Arm64Mnemonic.FCCMP,
        MnemonicCategory = Arm64MnemonicCategory.FloatingPointComparison,
        Op0 = GetRegister(instruction, 5, firstRegister),
        Op1 = GetRegister(instruction, 16, firstRegister),
        Op2 = Arm64Operand.FromImmediate(instruction.GetBits(0, 4)),
        FinalOpConditionCode = (Arm64ConditionCode)instruction.GetBits(12, 4),
    };

    private static Arm64Instruction ConditionalSelect(uint instruction, Arm64Register firstRegister) => new()
    {
        Mnemonic = Arm64Mnemonic.FCSEL,
        MnemonicCategory = Arm64MnemonicCategory.FloatingPointComparison,
        Op0 = GetRegister(instruction, 0, firstRegister),
        Op1 = GetRegister(instruction, 5, firstRegister),
        Op2 = GetRegister(instruction, 16, firstRegister),
        FinalOpConditionCode = (Arm64ConditionCode)instruction.GetBits(12, 4),
    };

    private static Arm64Operand GetRegister(uint instruction, int lowestBit, Arm64Register firstRegister) =>
        Arm64Operand.FromRegister(firstRegister + (int)instruction.GetBits(lowestBit, 5));
}
