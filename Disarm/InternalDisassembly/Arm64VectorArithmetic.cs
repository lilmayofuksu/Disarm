namespace Disarm.InternalDisassembly;

/// <summary>
/// Vector instructions with three registers. The ones with two registers and an element are in <see cref="Arm64VectorByElement"/>.
/// </summary>
internal static class Arm64VectorArithmetic
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(24))
            return Arm64VectorByElement.Disassemble(instruction);

        if (instruction.TestBit(21))
            return instruction.TestBit(10) ? ThreeSame(instruction) : ThreeDifferent(instruction);

        return instruction.TestBit(15) ? ThreeSameExtension(instruction) : ThreeSameHalfPrecision(instruction);
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        if (instruction.Mnemonic != Arm64Mnemonic.ORR || instruction.Op1Reg != instruction.Op2Reg)
            return;

        instruction.Mnemonic = Arm64Mnemonic.MOV;
        instruction.MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister;
        instruction.Op2 = default;
    }

    /// <summary>
    /// Returns the arrangement of elements of 8 &lt;&lt; <paramref name="size"/> bits that fill the lower half of a register, or all of it.
    /// </summary>
    public static Arm64ArrangementSpecifier GetArrangement(uint size, bool isFullRegister) => size switch
    {
        0b00 => isFullRegister ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB,
        0b01 => isFullRegister ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH,
        0b10 => isFullRegister ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS,
        _ => isFullRegister ? Arm64ArrangementSpecifier.TwoD : Arm64ArrangementSpecifier.OneD,
    };

    public static Arm64Operand GetVector(uint instruction, int lowestBit, Arm64ArrangementSpecifier arrangement) =>
        Arm64Operand.FromRegister(Arm64Register.V0 + (int)instruction.GetBits(lowestBit, 5), arrangement);

    private static Arm64Instruction ThreeSame(uint instruction)
    {
        var opcode = instruction.GetBits(11, 5);
        if (opcode == 0b00011)
            return ThreeSameLogical(instruction);

        return opcode < 0b11000 ? ThreeSameInteger(instruction) : ThreeSameFloatingPoint(instruction);
    }

    private static Arm64Instruction ThreeSameLogical(uint instruction)
    {
        var u = instruction.TestBit(29);
        var mnemonic = instruction.GetBits(22, 2) switch
        {
            0b00 => u ? Arm64Mnemonic.EOR : Arm64Mnemonic.AND,
            0b01 => u ? Arm64Mnemonic.BSL : Arm64Mnemonic.BIC,
            0b10 => u ? Arm64Mnemonic.BIT : Arm64Mnemonic.ORR,
            _ => u ? Arm64Mnemonic.BIF : Arm64Mnemonic.ORN,
        };

        return CreateThreeSame(instruction, mnemonic, GetArrangement(0b00, instruction.TestBit(30)));
    }

    private static Arm64Instruction ThreeSameInteger(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(11, 5);

        var mnemonic = opcode switch
        {
            0b00000 => u ? Arm64Mnemonic.UHADD : Arm64Mnemonic.SHADD,
            0b00001 => u ? Arm64Mnemonic.UQADD : Arm64Mnemonic.SQADD,
            0b00010 => u ? Arm64Mnemonic.URHADD : Arm64Mnemonic.SRHADD,
            0b00100 => u ? Arm64Mnemonic.UHSUB : Arm64Mnemonic.SHSUB,
            0b00101 => u ? Arm64Mnemonic.UQSUB : Arm64Mnemonic.SQSUB,
            0b00110 => u ? Arm64Mnemonic.CMHI : Arm64Mnemonic.CMGT,
            0b00111 => u ? Arm64Mnemonic.CMHS : Arm64Mnemonic.CMGE,
            0b01000 => u ? Arm64Mnemonic.USHL : Arm64Mnemonic.SSHL,
            0b01001 => u ? Arm64Mnemonic.UQSHL : Arm64Mnemonic.SQSHL,
            0b01010 => u ? Arm64Mnemonic.URSHL : Arm64Mnemonic.SRSHL,
            0b01011 => u ? Arm64Mnemonic.UQRSHL : Arm64Mnemonic.SQRSHL,
            0b01100 => u ? Arm64Mnemonic.UMAX : Arm64Mnemonic.SMAX,
            0b01101 => u ? Arm64Mnemonic.UMIN : Arm64Mnemonic.SMIN,
            0b01110 => u ? Arm64Mnemonic.UABD : Arm64Mnemonic.SABD,
            0b01111 => u ? Arm64Mnemonic.UABA : Arm64Mnemonic.SABA,
            0b10000 => u ? Arm64Mnemonic.SUB : Arm64Mnemonic.ADD,
            0b10001 => u ? Arm64Mnemonic.CMEQ : Arm64Mnemonic.CMTST,
            0b10010 => u ? Arm64Mnemonic.MLS : Arm64Mnemonic.MLA,
            0b10011 => u ? Arm64Mnemonic.PMUL : Arm64Mnemonic.MUL,
            0b10100 => u ? Arm64Mnemonic.UMAXP : Arm64Mnemonic.SMAXP,
            0b10101 => u ? Arm64Mnemonic.UMINP : Arm64Mnemonic.SMINP,
            0b10110 => u ? Arm64Mnemonic.SQRDMULH : Arm64Mnemonic.SQDMULH,
            0b10111 when !u => Arm64Mnemonic.ADDP,
            _ => Arm64Mnemonic.INVALID,
        };

        var isSizeAllocated = opcode switch
        {
            0b00001 or (>= 0b00101 and <= 0b01011) or 0b10000 or 0b10001 or 0b10111 => size != 0b11 || q,
            0b10011 when u => size == 0b00,
            0b10110 => size is 0b01 or 0b10,
            _ => size != 0b11,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || !isSizeAllocated)
            return Arm64Instruction.Undefined;

        var isComparison = opcode is 0b00110 or 0b00111 or 0b10001;
        return CreateThreeSame(instruction, mnemonic, GetArrangement(size, q), isComparison);
    }

    private static Arm64Instruction ThreeSameFloatingPoint(uint instruction)
    {
        var q = instruction.TestBit(30);
        var isDouble = instruction.TestBit(22);

        //The widening multiplications take two opcodes that the other instructions leave free
        var isWidening = instruction.GetBits(11, 5) == (instruction.TestBit(29) ? 0b11001u : 0b11101u);
        if (isWidening)
            return isDouble ? Arm64Instruction.Undefined : ThreeSameWideningFloatingPoint(instruction);

        var mnemonic = GetFloatingPointMnemonic(instruction);
        if (mnemonic == Arm64Mnemonic.INVALID || isDouble && !q)
            return Arm64Instruction.Undefined;

        return CreateThreeSame(instruction, mnemonic, GetArrangement(isDouble ? 0b11u : 0b10u, q), IsFloatingPointComparison(instruction));
    }

    private static Arm64Instruction ThreeSameHalfPrecision(uint instruction)
    {
        if (!instruction.TestBit(22) || instruction.TestBit(14))
            return Arm64Instruction.Undefined;

        var mnemonic = GetFloatingPointMnemonic(instruction);
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return CreateThreeSame(instruction, mnemonic, GetArrangement(0b01, instruction.TestBit(30)), IsFloatingPointComparison(instruction));
    }

    /// <summary>
    /// Decodes U, the upper bit of size and the lower three of the opcode, which mean the same for every precision.
    /// </summary>
    private static Arm64Mnemonic GetFloatingPointMnemonic(uint instruction)
    {
        var u = instruction.TestBit(29);
        var opcode = instruction.GetBits(23, 1) << 3 | instruction.GetBits(11, 3);

        return opcode switch
        {
            0b0000 => u ? Arm64Mnemonic.FMAXNMP : Arm64Mnemonic.FMAXNM,
            0b0001 when !u => Arm64Mnemonic.FMLA,
            0b0010 => u ? Arm64Mnemonic.FADDP : Arm64Mnemonic.FADD,
            0b0011 => u ? Arm64Mnemonic.FMUL : Arm64Mnemonic.FMULX,
            0b0100 => u ? Arm64Mnemonic.FCMGE : Arm64Mnemonic.FCMEQ,
            0b0101 when u => Arm64Mnemonic.FACGE,
            0b0110 => u ? Arm64Mnemonic.FMAXP : Arm64Mnemonic.FMAX,
            0b0111 => u ? Arm64Mnemonic.FDIV : Arm64Mnemonic.FRECPS,
            0b1000 => u ? Arm64Mnemonic.FMINNMP : Arm64Mnemonic.FMINNM,
            0b1001 when !u => Arm64Mnemonic.FMLS,
            0b1010 => u ? Arm64Mnemonic.FABD : Arm64Mnemonic.FSUB,
            0b1011 => u ? Arm64Mnemonic.FAMIN : Arm64Mnemonic.FAMAX,
            0b1100 when u => Arm64Mnemonic.FCMGT,
            0b1101 when u => Arm64Mnemonic.FACGT,
            0b1110 => u ? Arm64Mnemonic.FMINP : Arm64Mnemonic.FMIN,
            0b1111 => u ? Arm64Mnemonic.FSCALE : Arm64Mnemonic.FRSQRTS,
            _ => Arm64Mnemonic.INVALID,
        };
    }

    private static bool IsFloatingPointComparison(uint instruction) => instruction.GetBits(12, 2) == 0b10;

    private static Arm64Instruction ThreeSameWideningFloatingPoint(uint instruction)
    {
        var q = instruction.TestBit(30);
        var isUpperHalf = instruction.TestBit(29);
        var isSubtraction = instruction.TestBit(23);

        var mnemonic = isSubtraction
            ? isUpperHalf ? Arm64Mnemonic.FMLSL2 : Arm64Mnemonic.FMLSL
            : isUpperHalf ? Arm64Mnemonic.FMLAL2 : Arm64Mnemonic.FMLAL;

        //Only half of the source elements are used: a quarter of the register, or half of it with Q set
        var source = q ? Arm64ArrangementSpecifier.FourH : Arm64ArrangementSpecifier.TwoH;
        return Create(instruction, mnemonic, GetArrangement(0b10, q), source, source);
    }

    private static Arm64Instruction ThreeDifferent(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 4);

        var mnemonic = opcode switch
        {
            0b0000 when u => q ? Arm64Mnemonic.UADDL2 : Arm64Mnemonic.UADDL,
            0b0000 => q ? Arm64Mnemonic.SADDL2 : Arm64Mnemonic.SADDL,
            0b0001 when u => q ? Arm64Mnemonic.UADDW2 : Arm64Mnemonic.UADDW,
            0b0001 => q ? Arm64Mnemonic.SADDW2 : Arm64Mnemonic.SADDW,
            0b0010 when u => q ? Arm64Mnemonic.USUBL2 : Arm64Mnemonic.USUBL,
            0b0010 => q ? Arm64Mnemonic.SSUBL2 : Arm64Mnemonic.SSUBL,
            0b0011 when u => q ? Arm64Mnemonic.USUBW2 : Arm64Mnemonic.USUBW,
            0b0011 => q ? Arm64Mnemonic.SSUBW2 : Arm64Mnemonic.SSUBW,
            0b0100 when u => q ? Arm64Mnemonic.RADDHN2 : Arm64Mnemonic.RADDHN,
            0b0100 => q ? Arm64Mnemonic.ADDHN2 : Arm64Mnemonic.ADDHN,
            0b0101 when u => q ? Arm64Mnemonic.UABAL2 : Arm64Mnemonic.UABAL,
            0b0101 => q ? Arm64Mnemonic.SABAL2 : Arm64Mnemonic.SABAL,
            0b0110 when u => q ? Arm64Mnemonic.RSUBHN2 : Arm64Mnemonic.RSUBHN,
            0b0110 => q ? Arm64Mnemonic.SUBHN2 : Arm64Mnemonic.SUBHN,
            0b0111 when u => q ? Arm64Mnemonic.UABDL2 : Arm64Mnemonic.UABDL,
            0b0111 => q ? Arm64Mnemonic.SABDL2 : Arm64Mnemonic.SABDL,
            0b1000 when u => q ? Arm64Mnemonic.UMLAL2 : Arm64Mnemonic.UMLAL,
            0b1000 => q ? Arm64Mnemonic.SMLAL2 : Arm64Mnemonic.SMLAL,
            0b1001 when !u => q ? Arm64Mnemonic.SQDMLAL2 : Arm64Mnemonic.SQDMLAL,
            0b1010 when u => q ? Arm64Mnemonic.UMLSL2 : Arm64Mnemonic.UMLSL,
            0b1010 => q ? Arm64Mnemonic.SMLSL2 : Arm64Mnemonic.SMLSL,
            0b1011 when !u => q ? Arm64Mnemonic.SQDMLSL2 : Arm64Mnemonic.SQDMLSL,
            0b1100 when u => q ? Arm64Mnemonic.UMULL2 : Arm64Mnemonic.UMULL,
            0b1100 => q ? Arm64Mnemonic.SMULL2 : Arm64Mnemonic.SMULL,
            0b1101 when !u => q ? Arm64Mnemonic.SQDMULL2 : Arm64Mnemonic.SQDMULL,
            0b1110 when !u => q ? Arm64Mnemonic.PMULL2 : Arm64Mnemonic.PMULL,
            _ => Arm64Mnemonic.INVALID,
        };

        var isSizeAllocated = opcode switch
        {
            0b1001 or 0b1011 or 0b1101 => size is 0b01 or 0b10,
            0b1110 => size is 0b00 or 0b11,
            _ => size != 0b11,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || !isSizeAllocated)
            return Arm64Instruction.Undefined;

        var narrow = GetArrangement(size, q);
        var wide = size == 0b11 ? Arm64ArrangementSpecifier.OneQ : GetArrangement(size + 1, true);

        return opcode switch
        {
            0b0001 or 0b0011 => Create(instruction, mnemonic, wide, wide, narrow),
            0b0100 or 0b0110 => Create(instruction, mnemonic, narrow, wide, wide),
            _ => Create(instruction, mnemonic, wide, narrow, narrow),
        };
    }

    private static Arm64Instruction ThreeSameExtension(uint instruction)
    {
        var u = instruction.TestBit(29);

        return instruction.GetBits(11, 4) switch
        {
            0b0000 or 0b0001 when u => RoundingMultiplyAccumulate(instruction),
            0b0010 or 0b0011 => IntegerDotProduct(instruction),
            0b0100 or 0b0101 => IntegerMatrixMultiplication(instruction),
            0b1101 => FloatingPointMatrixMultiplication(instruction),
            0b1111 => FloatingPointDotProduct(instruction),
            >= 0b1000 when u => ComplexNumbers(instruction),
            0b1000 => LongWideningEightBitFloatingPoint(instruction),
            0b1110 => NarrowToEightBitFloatingPoint(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction RoundingMultiplyAccumulate(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        if (size is not (0b01 or 0b10))
            return Arm64Instruction.Undefined;

        return CreateThreeSame(instruction, instruction.TestBit(11) ? Arm64Mnemonic.SQRDMLSH : Arm64Mnemonic.SQRDMLAH, GetArrangement(size, instruction.TestBit(30)));
    }

    /// <summary>
    /// FCMLA, which rotates by any multiple of 90 degrees, and FCADD, only by 90 or 270.
    /// </summary>
    private static Arm64Instruction ComplexNumbers(uint instruction)
    {
        var q = instruction.TestBit(30);
        var size = instruction.GetBits(22, 2);
        if (size == 0b00 || size == 0b11 && !q)
            return Arm64Instruction.Undefined;

        var isMultiplication = !instruction.TestBit(13);
        var decoded = CreateThreeSame(instruction, isMultiplication ? Arm64Mnemonic.FCMLA : Arm64Mnemonic.FCADD, GetArrangement(size, q));
        decoded.Op3 = Arm64Operand.FromImmediate(isMultiplication ? instruction.GetBits(11, 2) * 90 : instruction.TestBit(12) ? 270 : 90);
        return decoded;
    }

    private static Arm64Instruction IntegerDotProduct(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var hasMixedSigns = instruction.TestBit(11);
        if (instruction.GetBits(22, 2) != 0b10 || hasMixedSigns && u)
            return Arm64Instruction.Undefined;

        var mnemonic = hasMixedSigns ? Arm64Mnemonic.USDOT : u ? Arm64Mnemonic.UDOT : Arm64Mnemonic.SDOT;
        var source = GetArrangement(0b00, q);
        return Create(instruction, mnemonic, GetArrangement(0b10, q), source, source);
    }

    private static Arm64Instruction IntegerMatrixMultiplication(uint instruction)
    {
        var u = instruction.TestBit(29);
        var hasMixedSigns = instruction.TestBit(11);
        if (!instruction.TestBit(30) || instruction.GetBits(22, 2) != 0b10 || hasMixedSigns && u)
            return Arm64Instruction.Undefined;

        var mnemonic = hasMixedSigns ? Arm64Mnemonic.USMMLA : u ? Arm64Mnemonic.UMMLA : Arm64Mnemonic.SMMLA;
        return Create(instruction, mnemonic, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.SixteenB, Arm64ArrangementSpecifier.SixteenB);
    }

    private static Arm64Instruction FloatingPointMatrixMultiplication(uint instruction)
    {
        if (!instruction.TestBit(30))
            return Arm64Instruction.Undefined;

        //U:size
        var (mnemonic, destination, source) = (instruction.GetBits(29, 1) << 2 | instruction.GetBits(22, 2)) switch
        {
            0b0_01 => (Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.EightH),
            0b0_11 => (Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.EightH, Arm64ArrangementSpecifier.EightH),
            0b1_00 => (Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.EightH, Arm64ArrangementSpecifier.SixteenB),
            0b1_01 => (Arm64Mnemonic.BFMMLA, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.EightH),
            0b1_10 => (Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.SixteenB),
            _ => (Arm64Mnemonic.INVALID, Arm64ArrangementSpecifier.None, Arm64ArrangementSpecifier.None),
        };

        return mnemonic == Arm64Mnemonic.INVALID ? Arm64Instruction.Undefined : Create(instruction, mnemonic, destination, source, source);
    }

    private static Arm64Instruction FloatingPointDotProduct(uint instruction)
    {
        var q = instruction.TestBit(30);
        var size = instruction.GetBits(22, 2);

        //U:size
        var (mnemonic, destinationSize, sourceSize) = (instruction.GetBits(29, 1) << 2 | size) switch
        {
            0b0_00 => (Arm64Mnemonic.FDOT, 0b10u, 0b00u),
            0b0_01 => (Arm64Mnemonic.FDOT, 0b01u, 0b00u),
            0b0_10 => (Arm64Mnemonic.FDOT, 0b10u, 0b01u),
            0b0_11 => (q ? Arm64Mnemonic.FMLALT : Arm64Mnemonic.FMLALB, 0b01u, 0b00u),
            0b1_01 => (Arm64Mnemonic.BFDOT, 0b10u, 0b01u),
            0b1_11 => (q ? Arm64Mnemonic.BFMLALT : Arm64Mnemonic.BFMLALB, 0b10u, 0b01u),
            _ => (Arm64Mnemonic.INVALID, 0u, 0u),
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //The last size isn't a dot product. It uses Q to choose between the even and odd elements, its registers are always full.
        var isFullRegister = q || size == 0b11;
        var source = GetArrangement(sourceSize, isFullRegister);
        return Create(instruction, mnemonic, GetArrangement(destinationSize, isFullRegister), source, source);
    }

    private static Arm64Instruction LongWideningEightBitFloatingPoint(uint instruction)
    {
        if (instruction.TestBit(23))
            return Arm64Instruction.Undefined;

        return Create(instruction, GetLongWideningMnemonic(instruction), Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.SixteenB, Arm64ArrangementSpecifier.SixteenB);
    }

    /// <summary>
    /// Decodes Q and the lower bit of size, which say where in every group of four the element is that gets multiplied.
    /// </summary>
    public static Arm64Mnemonic GetLongWideningMnemonic(uint instruction) => instruction.TestBit(30)
        ? instruction.TestBit(22) ? Arm64Mnemonic.FMLALLTT : Arm64Mnemonic.FMLALLTB
        : instruction.TestBit(22) ? Arm64Mnemonic.FMLALLBT : Arm64Mnemonic.FMLALLBB;

    /// <summary>
    /// FCVTN with two sources. Two registers of words only fill half of the destination, so those have an FCVTN2 as well.
    /// </summary>
    private static Arm64Instruction NarrowToEightBitFloatingPoint(uint instruction)
    {
        if (instruction.TestBit(23))
            return Arm64Instruction.Undefined;

        var q = instruction.TestBit(30);
        var hasHalfPrecisionSources = instruction.TestBit(22);
        var mnemonic = q && !hasHalfPrecisionSources ? Arm64Mnemonic.FCVTN2 : Arm64Mnemonic.FCVTN;
        var source = hasHalfPrecisionSources ? GetArrangement(0b01, q) : Arm64ArrangementSpecifier.FourS;

        var decoded = Create(instruction, mnemonic, GetArrangement(0b00, q), source, source);
        decoded.MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion;
        return decoded;
    }

    private static Arm64Instruction CreateThreeSame(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier arrangement, bool isComparison = false)
    {
        var decoded = Create(instruction, mnemonic, arrangement, arrangement, arrangement);
        if (isComparison)
            decoded.MnemonicCategory = Arm64MnemonicCategory.SimdComparison;
        return decoded;
    }

    private static Arm64Instruction Create(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier firstSource, Arm64ArrangementSpecifier secondSource) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
        Op0 = GetVector(instruction, 0, destination),
        Op1 = GetVector(instruction, 5, firstSource),
        Op2 = GetVector(instruction, 16, secondSource),
    };
}
