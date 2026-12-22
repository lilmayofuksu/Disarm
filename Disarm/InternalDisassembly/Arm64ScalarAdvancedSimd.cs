namespace Disarm.InternalDisassembly;

/// <summary>
/// Scalar SIMD instructions, and the SHA1 and SHA256 ones that share their encoding space.
/// </summary>
internal static class Arm64ScalarAdvancedSimd
{
    //The size of an element or a scalar register, as the instructions encode it
    private const uint ByteSize = 0;
    private const uint HalfSize = 1;
    private const uint SingleSize = 2;
    private const uint DoubleSize = 3;

    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(24))
        {
            if (!instruction.TestBit(10))
                return ByElement(instruction);

            return instruction.TestBit(23) ? Arm64Instruction.Undefined : ShiftByImmediate(instruction);
        }

        if (instruction.TestBit(21))
        {
            if (instruction.TestBit(10))
                return ThreeSame(instruction);

            if (!instruction.TestBit(11))
                return ThreeDifferent(instruction);

            return instruction.GetBits(17, 4) switch
            {
                0b0000 => TwoRegisterMiscellaneous(instruction),
                0b0100 => ShaTwoRegister(instruction),
                0b1000 => Pairwise(instruction),
                0b1100 when instruction.TestBit(22) => FloatingPointTwoRegister(instruction, HalfSize),
                _ => Arm64Instruction.Undefined,
            };
        }

        if (!instruction.TestBit(10))
            return ShaThreeRegister(instruction);

        if (instruction.TestBit(15))
            return ThreeSameExtra(instruction);

        if (instruction.GetBits(22, 2) == 0)
            return Copy(instruction);

        //Bits 14 and 22 are fixed in the half precision instructions
        return instruction.TestBit(22) && !instruction.TestBit(14)
            ? FloatingPointThreeSame(instruction, HalfSize)
            : Arm64Instruction.Undefined;
    }

    private static Arm64Instruction Copy(uint instruction)
    {
        var imm5 = instruction.GetBits(16, 5);
        if (instruction.TestBit(29) || instruction.GetBits(11, 4) != 0 || (imm5 & 0b1111) == 0)
            return Arm64Instruction.Undefined;

        //The lowest set bit gives the size, the bits above it are the index
        var size = imm5.TestBit(0) ? ByteSize : imm5.TestBit(1) ? HalfSize : imm5.TestBit(2) ? SingleSize : DoubleSize;

        return new()
        {
            Mnemonic = Arm64Mnemonic.DUP,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            Op0 = Arm64Operand.FromRegister(GetScalar(instruction, 0, size)),
            Op1 = CreateElement(instruction.GetBits(5, 5), size, imm5 >> (int)(size + 1)),
        };
    }

    private static Arm64Instruction ThreeSame(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(11, 5);
        if (opcode >= 0b11000)
            return FloatingPointThreeSame(instruction, GetSingleOrDoubleSize(instruction));

        var u = instruction.TestBit(29);
        var mnemonic = opcode switch
        {
            0b00001 => u ? Arm64Mnemonic.UQADD : Arm64Mnemonic.SQADD,
            0b00101 => u ? Arm64Mnemonic.UQSUB : Arm64Mnemonic.SQSUB,
            0b01001 => u ? Arm64Mnemonic.UQSHL : Arm64Mnemonic.SQSHL,
            0b01011 => u ? Arm64Mnemonic.UQRSHL : Arm64Mnemonic.SQRSHL,
            0b10110 when size is HalfSize or SingleSize => u ? Arm64Mnemonic.SQRDMULH : Arm64Mnemonic.SQDMULH,
            0b00110 when size == DoubleSize => u ? Arm64Mnemonic.CMHI : Arm64Mnemonic.CMGT,
            0b00111 when size == DoubleSize => u ? Arm64Mnemonic.CMHS : Arm64Mnemonic.CMGE,
            0b01000 when size == DoubleSize => u ? Arm64Mnemonic.USHL : Arm64Mnemonic.SSHL,
            0b01010 when size == DoubleSize => u ? Arm64Mnemonic.URSHL : Arm64Mnemonic.SRSHL,
            0b10000 when size == DoubleSize => u ? Arm64Mnemonic.SUB : Arm64Mnemonic.ADD,
            0b10001 when size == DoubleSize => u ? Arm64Mnemonic.CMEQ : Arm64Mnemonic.CMTST,
            _ => Arm64Mnemonic.INVALID,
        };

        var isComparison = opcode is 0b00110 or 0b00111 or 0b10001;
        var category = isComparison ? Arm64MnemonicCategory.SimdComparison : Arm64MnemonicCategory.SimdScalarMath;
        return CreateThreeRegister(instruction, mnemonic, category, size, size);
    }

    /// <summary>
    /// The instructions of <see cref="ThreeSame"/> on floating point numbers. The half precision ones have their own encodings with the same opcodes.
    /// </summary>
    private static Arm64Instruction FloatingPointThreeSame(uint instruction, uint size)
    {
        var opcode = instruction.GetBits(11, 3);
        var mnemonic = (opcode << 2 | instruction.GetBits(29, 1) << 1 | instruction.GetBits(23, 1)) switch
        {
            0b010_1_1 => Arm64Mnemonic.FABD,
            0b011_0_0 => Arm64Mnemonic.FMULX,
            0b100_0_0 => Arm64Mnemonic.FCMEQ,
            0b100_1_0 => Arm64Mnemonic.FCMGE,
            0b100_1_1 => Arm64Mnemonic.FCMGT,
            0b101_1_0 => Arm64Mnemonic.FACGE,
            0b101_1_1 => Arm64Mnemonic.FACGT,
            0b111_0_0 => Arm64Mnemonic.FRECPS,
            0b111_0_1 => Arm64Mnemonic.FRSQRTS,
            _ => Arm64Mnemonic.INVALID,
        };

        var isComparison = opcode is 0b100 or 0b101;
        var category = isComparison ? Arm64MnemonicCategory.SimdComparison : Arm64MnemonicCategory.SimdScalarMath;
        return CreateThreeRegister(instruction, mnemonic, category, size, size);
    }

    private static Arm64Instruction ThreeSameExtra(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        if (!instruction.TestBit(29) || size is not (HalfSize or SingleSize))
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.GetBits(11, 4) switch
        {
            0b0000 => Arm64Mnemonic.SQRDMLAH,
            0b0001 => Arm64Mnemonic.SQRDMLSH,
            _ => Arm64Mnemonic.INVALID,
        };

        return CreateThreeRegister(instruction, mnemonic, Arm64MnemonicCategory.SimdScalarMath, size, size);
    }

    private static Arm64Instruction ThreeDifferent(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        if (instruction.TestBit(29) || size is not (HalfSize or SingleSize))
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.GetBits(12, 4) switch
        {
            0b1001 => Arm64Mnemonic.SQDMLAL,
            0b1011 => Arm64Mnemonic.SQDMLSL,
            0b1101 => Arm64Mnemonic.SQDMULL,
            _ => Arm64Mnemonic.INVALID,
        };

        return CreateThreeRegister(instruction, mnemonic, Arm64MnemonicCategory.SimdScalarMath, size + 1, size);
    }

    private static Arm64Instruction TwoRegisterMiscellaneous(uint instruction)
    {
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);

        switch (instruction.GetBits(12, 5))
        {
            case 0b00011:
                return CreateTwoRegister(instruction, u ? Arm64Mnemonic.USQADD : Arm64Mnemonic.SUQADD, Arm64MnemonicCategory.SimdScalarMath, size, size);
            case 0b00111:
                return CreateTwoRegister(instruction, u ? Arm64Mnemonic.SQNEG : Arm64Mnemonic.SQABS, Arm64MnemonicCategory.SimdScalarMath, size, size);
            case 0b01000 when size == DoubleSize:
                return CreateComparisonWithZero(instruction, u ? Arm64Mnemonic.CMGE : Arm64Mnemonic.CMGT);
            case 0b01001 when size == DoubleSize:
                return CreateComparisonWithZero(instruction, u ? Arm64Mnemonic.CMLE : Arm64Mnemonic.CMEQ);
            case 0b01010 when size == DoubleSize && !u:
                return CreateComparisonWithZero(instruction, Arm64Mnemonic.CMLT);
            case 0b01011 when size == DoubleSize:
                return CreateTwoRegister(instruction, u ? Arm64Mnemonic.NEG : Arm64Mnemonic.ABS, Arm64MnemonicCategory.SimdScalarMath, size, size);
            case 0b10010 when size != DoubleSize && u:
                return CreateTwoRegister(instruction, Arm64Mnemonic.SQXTUN, Arm64MnemonicCategory.SimdScalarMath, size, size + 1);
            case 0b10100 when size != DoubleSize:
                return CreateTwoRegister(instruction, u ? Arm64Mnemonic.UQXTN : Arm64Mnemonic.SQXTN, Arm64MnemonicCategory.SimdScalarMath, size, size + 1);
            case 0b10110 when size == 0b01 && u:
                return CreateTwoRegister(instruction, Arm64Mnemonic.FCVTXN, Arm64MnemonicCategory.SimdScalarConversion, SingleSize, DoubleSize);
            default:
                return FloatingPointTwoRegister(instruction, GetSingleOrDoubleSize(instruction));
        }
    }

    /// <summary>
    /// The instructions of <see cref="TwoRegisterMiscellaneous"/> on floating point numbers. The half precision ones have their own encodings with the
    /// same opcodes.
    /// </summary>
    private static Arm64Instruction FloatingPointTwoRegister(uint instruction, uint size)
    {
        var opcode = instruction.GetBits(12, 5);
        var mnemonic = (opcode << 2 | instruction.GetBits(29, 1) << 1 | instruction.GetBits(23, 1)) switch
        {
            0b01100_0_1 => Arm64Mnemonic.FCMGT,
            0b01100_1_1 => Arm64Mnemonic.FCMGE,
            0b01101_0_1 => Arm64Mnemonic.FCMEQ,
            0b01101_1_1 => Arm64Mnemonic.FCMLE,
            0b01110_0_1 => Arm64Mnemonic.FCMLT,
            0b11010_0_0 => Arm64Mnemonic.FCVTNS,
            0b11010_0_1 => Arm64Mnemonic.FCVTPS,
            0b11010_1_0 => Arm64Mnemonic.FCVTNU,
            0b11010_1_1 => Arm64Mnemonic.FCVTPU,
            0b11011_0_0 => Arm64Mnemonic.FCVTMS,
            0b11011_0_1 => Arm64Mnemonic.FCVTZS,
            0b11011_1_0 => Arm64Mnemonic.FCVTMU,
            0b11011_1_1 => Arm64Mnemonic.FCVTZU,
            0b11100_0_0 => Arm64Mnemonic.FCVTAS,
            0b11100_1_0 => Arm64Mnemonic.FCVTAU,
            0b11101_0_0 => Arm64Mnemonic.SCVTF,
            0b11101_0_1 => Arm64Mnemonic.FRECPE,
            0b11101_1_0 => Arm64Mnemonic.UCVTF,
            0b11101_1_1 => Arm64Mnemonic.FRSQRTE,
            0b11111_0_1 => Arm64Mnemonic.FRECPX,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        if (opcode <= 0b01110)
            return CreateTwoRegister(instruction, mnemonic, Arm64MnemonicCategory.SimdComparison, size, size) with { Op2 = Arm64Operand.FromFloatingPointImmediate(0) };

        var isEstimate = mnemonic is Arm64Mnemonic.FRECPE or Arm64Mnemonic.FRSQRTE or Arm64Mnemonic.FRECPX;
        var category = isEstimate ? Arm64MnemonicCategory.SimdScalarMath : Arm64MnemonicCategory.SimdScalarConversion;
        return CreateTwoRegister(instruction, mnemonic, category, size, size);
    }

    private static Arm64Instruction Pairwise(uint instruction)
    {
        var u = instruction.TestBit(29);
        var opcode = instruction.GetBits(12, 5);

        if (opcode == 0b11011)
        {
            var isAllocated = !u && instruction.GetBits(22, 2) == DoubleSize;
            return isAllocated ? CreatePairwise(instruction, Arm64Mnemonic.ADDP, DoubleSize) : Arm64Instruction.Undefined;
        }

        //Half precision when U is clear, and bit 22 with it
        if (!u && instruction.TestBit(22))
            return Arm64Instruction.Undefined;

        var mnemonic = (opcode << 1 | instruction.GetBits(23, 1)) switch
        {
            0b01100_0 => Arm64Mnemonic.FMAXNMP,
            0b01100_1 => Arm64Mnemonic.FMINNMP,
            0b01101_0 => Arm64Mnemonic.FADDP,
            0b01111_0 => Arm64Mnemonic.FMAXP,
            0b01111_1 => Arm64Mnemonic.FMINP,
            _ => Arm64Mnemonic.INVALID,
        };

        return mnemonic == Arm64Mnemonic.INVALID
            ? Arm64Instruction.Undefined
            : CreatePairwise(instruction, mnemonic, u ? GetSingleOrDoubleSize(instruction) : HalfSize);
    }

    private static Arm64Instruction ByElement(uint instruction)
    {
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 4);

        var mnemonic = opcode switch
        {
            0b0001 when !u => Arm64Mnemonic.FMLA,
            0b0101 when !u => Arm64Mnemonic.FMLS,
            0b1001 => u ? Arm64Mnemonic.FMULX : Arm64Mnemonic.FMUL,
            0b0011 when !u => Arm64Mnemonic.SQDMLAL,
            0b0111 when !u => Arm64Mnemonic.SQDMLSL,
            0b1011 when !u => Arm64Mnemonic.SQDMULL,
            0b1100 when !u => Arm64Mnemonic.SQDMULH,
            0b1101 => u ? Arm64Mnemonic.SQRDMLAH : Arm64Mnemonic.SQRDMULH,
            0b1111 when u => Arm64Mnemonic.SQRDMLSH,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var isFloatingPoint = opcode is 0b0001 or 0b0101 or 0b1001;
        if (isFloatingPoint)
        {
            //Half precision is encoded as 00 here, and 01 is reserved
            if (size == 0b01)
                return Arm64Instruction.Undefined;
            if (size == 0b00)
                size = HalfSize;
        }
        else if (size is not (HalfSize or SingleSize))
            return Arm64Instruction.Undefined;

        //The larger the elements, the fewer of the bits H, L and M the index needs. M is part of the register number when it isn't one of them.
        var h = instruction.GetBits(11, 1);
        var l = instruction.GetBits(21, 1);
        var m = instruction.GetBits(20, 1);

        if (size == DoubleSize && l != 0)
            return Arm64Instruction.Undefined;

        var elementRegister = instruction.GetBits(16, size == HalfSize ? 4 : 5);
        var index = size switch
        {
            HalfSize => h << 2 | l << 1 | m,
            SingleSize => h << 1 | l,
            _ => h,
        };

        var isWidening = opcode is 0b0011 or 0b0111 or 0b1011;
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdScalarMath,
            Op0 = Arm64Operand.FromRegister(GetScalar(instruction, 0, isWidening ? size + 1 : size)),
            Op1 = Arm64Operand.FromRegister(GetScalar(instruction, 5, size)),
            Op2 = CreateElement(elementRegister, size, index),
        };
    }

    private static Arm64Instruction ShiftByImmediate(uint instruction)
    {
        var immh = instruction.GetBits(19, 4);
        if (immh == 0)
            return Arm64Instruction.Undefined;

        //The highest set bit gives the size, the bits below it and immb are the amount
        var size = immh >= 0b1000 ? DoubleSize : immh >= 0b0100 ? SingleSize : immh >= 0b0010 ? HalfSize : ByteSize;

        var u = instruction.TestBit(29);
        var opcode = instruction.GetBits(11, 5);
        var mnemonic = opcode switch
        {
            0b00000 when size == DoubleSize => u ? Arm64Mnemonic.USHR : Arm64Mnemonic.SSHR,
            0b00010 when size == DoubleSize => u ? Arm64Mnemonic.USRA : Arm64Mnemonic.SSRA,
            0b00100 when size == DoubleSize => u ? Arm64Mnemonic.URSHR : Arm64Mnemonic.SRSHR,
            0b00110 when size == DoubleSize => u ? Arm64Mnemonic.URSRA : Arm64Mnemonic.SRSRA,
            0b01000 when size == DoubleSize && u => Arm64Mnemonic.SRI,
            0b01010 when size == DoubleSize => u ? Arm64Mnemonic.SLI : Arm64Mnemonic.SHL,
            0b01100 when u => Arm64Mnemonic.SQSHLU,
            0b01110 => u ? Arm64Mnemonic.UQSHL : Arm64Mnemonic.SQSHL,
            0b10000 when size != DoubleSize && u => Arm64Mnemonic.SQSHRUN,
            0b10001 when size != DoubleSize && u => Arm64Mnemonic.SQRSHRUN,
            0b10010 when size != DoubleSize => u ? Arm64Mnemonic.UQSHRN : Arm64Mnemonic.SQSHRN,
            0b10011 when size != DoubleSize => u ? Arm64Mnemonic.UQRSHRN : Arm64Mnemonic.SQRSHRN,
            0b11100 when size != ByteSize => u ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF,
            0b11111 when size != ByteSize => u ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var isLeftShift = opcode is 0b01010 or 0b01100 or 0b01110;
        var isNarrowing = opcode is >= 0b10000 and <= 0b10011;
        var isConversion = opcode >= 0b11100;

        var elementBits = 8 << (int)size;
        var encodedAmount = (int)instruction.GetBits(16, 7);
        var amount = isLeftShift ? encodedAmount - elementBits : 2 * elementBits - encodedAmount;

        var category = isConversion ? Arm64MnemonicCategory.SimdScalarConversion : Arm64MnemonicCategory.SimdScalarMath;
        return CreateTwoRegister(instruction, mnemonic, category, size, isNarrowing ? size + 1 : size) with { Op2 = Arm64Operand.FromImmediate(amount) };
    }

    private static Arm64Instruction ShaTwoRegister(uint instruction)
    {
        if (instruction.TestBit(29) || instruction.GetBits(22, 2) != 0)
            return Arm64Instruction.Undefined;

        return instruction.GetBits(12, 5) switch
        {
            0b00000 => CreateTwoRegister(instruction, Arm64Mnemonic.SHA1H, Arm64MnemonicCategory.SimdCryptographic, SingleSize, SingleSize),
            0b00001 => CreateScheduleUpdate(instruction, Arm64Mnemonic.SHA1SU1),
            0b00010 => CreateScheduleUpdate(instruction, Arm64Mnemonic.SHA256SU0),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction ShaThreeRegister(uint instruction)
    {
        if (instruction.TestBit(29) || instruction.GetBits(22, 2) != 0 || instruction.TestBit(15) || instruction.TestBit(11))
            return Arm64Instruction.Undefined;

        var opcode = instruction.GetBits(12, 3);
        var mnemonic = opcode switch
        {
            0b000 => Arm64Mnemonic.SHA1C,
            0b001 => Arm64Mnemonic.SHA1P,
            0b010 => Arm64Mnemonic.SHA1M,
            0b011 => Arm64Mnemonic.SHA1SU0,
            0b100 => Arm64Mnemonic.SHA256H,
            0b101 => Arm64Mnemonic.SHA256H2,
            0b110 => Arm64Mnemonic.SHA256SU1,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var words = Arm64Operand.FromRegister(GetVector(instruction, 16), Arm64ArrangementSpecifier.FourS);

        if (mnemonic is Arm64Mnemonic.SHA1SU0 or Arm64Mnemonic.SHA256SU1)
            return CreateScheduleUpdate(instruction, mnemonic) with { Op2 = words };

        //The hash is in whole registers, except for the last part of a SHA1 one
        var isSha1 = opcode <= 0b010;
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdCryptographic,
            Op0 = Arm64Operand.FromRegister(GetVector(instruction, 0)),
            Op1 = Arm64Operand.FromRegister(isSha1 ? GetScalar(instruction, 5, SingleSize) : GetVector(instruction, 5)),
            Op2 = words,
        };
    }

    private static Arm64Instruction CreateScheduleUpdate(uint instruction, Arm64Mnemonic mnemonic) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdCryptographic,
        Op0 = Arm64Operand.FromRegister(GetVector(instruction, 0), Arm64ArrangementSpecifier.FourS),
        Op1 = Arm64Operand.FromRegister(GetVector(instruction, 5), Arm64ArrangementSpecifier.FourS),
    };

    private static Arm64Instruction CreateTwoRegister(uint instruction, Arm64Mnemonic mnemonic, Arm64MnemonicCategory category, uint destinationSize, uint sourceSize) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = category,
        Op0 = Arm64Operand.FromRegister(GetScalar(instruction, 0, destinationSize)),
        Op1 = Arm64Operand.FromRegister(GetScalar(instruction, 5, sourceSize)),
    };

    private static Arm64Instruction CreateComparisonWithZero(uint instruction, Arm64Mnemonic mnemonic) =>
        CreateTwoRegister(instruction, mnemonic, Arm64MnemonicCategory.SimdComparison, DoubleSize, DoubleSize) with { Op2 = Arm64Operand.FromImmediate(0) };

    private static Arm64Instruction CreateThreeRegister(uint instruction, Arm64Mnemonic mnemonic, Arm64MnemonicCategory category, uint destinationSize, uint sourceSize)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = category,
            Op0 = Arm64Operand.FromRegister(GetScalar(instruction, 0, destinationSize)),
            Op1 = Arm64Operand.FromRegister(GetScalar(instruction, 5, sourceSize)),
            Op2 = Arm64Operand.FromRegister(GetScalar(instruction, 16, sourceSize)),
        };
    }

    private static Arm64Instruction CreatePairwise(uint instruction, Arm64Mnemonic mnemonic, uint size) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdScalarMath,
        Op0 = Arm64Operand.FromRegister(GetScalar(instruction, 0, size)),
        Op1 = Arm64Operand.FromRegister(GetVector(instruction, 5), size switch
        {
            HalfSize => Arm64ArrangementSpecifier.TwoH,
            SingleSize => Arm64ArrangementSpecifier.TwoS,
            _ => Arm64ArrangementSpecifier.TwoD,
        }),
    };

    private static Arm64Operand CreateElement(uint register, uint size, uint index) => new()
    {
        Kind = Arm64OperandKind.VectorRegisterElement,
        Register = Arm64Register.V0 + (int)register,
        VectorElement = new(Arm64VectorElementWidth.B + (int)size, (int)index),
    };

    private static uint GetSingleOrDoubleSize(uint instruction) => instruction.TestBit(22) ? DoubleSize : SingleSize;

    private static Arm64Register GetScalar(uint instruction, int lowestBit, uint size) => Arm64SveUtils.ToScalarRegister(instruction.GetBits(lowestBit, 5), size);

    private static Arm64Register GetVector(uint instruction, int lowestBit) => Arm64Register.V0 + (int)instruction.GetBits(lowestBit, 5);
}
