namespace Disarm.InternalDisassembly;

/// <summary>
/// SME2 instructions on groups of vectors and on ZA vector groups (top byte 0xC1).
/// </summary>
internal static class Arm64SmeMultiVector
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (!instruction.TestBit(21) || !instruction.TestBit(15))
            return Arm64SmeMultiVectorArray.Disassemble(instruction);

        return instruction.GetBits(12, 3) switch
        {
            0b000 or 0b001 => DisassembleSelect(instruction),
            0b010 or 0b011 => DisassembleDestructive(instruction),
            0b100 => DisassembleClamp(instruction),
            0b101 => instruction.TestBit(11) || instruction.GetBits(22, 2) == 0b11 && instruction.TestBit(10)
                ? DisassembleNarrowingShift(instruction)
                : DisassemblePermuteOfTwoVectors(instruction),
            0b110 when instruction.GetBits(10, 2) == 0 => DisassembleUnary(instruction),
            0b110 when instruction.GetBits(10, 2) != 0b11 => DisassembleMultiplication(instruction),
            0b111 => Arm64SmeLookupTables.DisassembleSixBitLookupInVectors(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    /// <summary>
    /// The registers of a group are consecutive and the first one's number is a multiple of their count.
    /// </summary>
    public static bool IsAligned(uint firstRegister, int count) => (firstRegister & (uint)(count - 1)) == 0;

    public static Arm64Operand CreateGroup(uint firstRegister, int count, Arm64ArrangementSpecifier arrangement) =>
        Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)firstRegister, count, arrangement);

    private static Arm64Instruction DisassembleSelect(uint instruction)
    {
        //Bit 16 is the size of the groups, so it isn't part of the second one's register number
        var count = instruction.TestBit(16) ? 4 : 2;
        var zd = instruction.GetBits(0, 5);
        var zn = instruction.GetBits(5, 5);
        var zm = instruction.GetBits(17, 4) << 1;
        if (!IsAligned(zd, count) || !IsAligned(zn, count) || !IsAligned(zm, count))
            return Arm64Instruction.Undefined;

        var arrangement = Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2));
        return new()
        {
            Mnemonic = Arm64Mnemonic.SEL,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, count, arrangement),
            Op1 = Arm64Operand.FromRegister(Arm64Register.PN8 + (int)instruction.GetBits(10, 3)),
            Op2 = CreateGroup(zn, count, arrangement),
            Op3 = CreateGroup(zm, count, arrangement),
        };
    }

    /// <summary>
    /// Arithmetic between a group and either one vector or another group, which overwrites the first group.
    /// </summary>
    private static Arm64Instruction DisassembleDestructive(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var hasSecondGroup = instruction.TestBit(12);

        //The same bit chooses the signedness of integers, and between maximum and minimum of floating-point numbers
        var isUnsigned = instruction.TestBit(0);
        var isMinimum = instruction.TestBit(0);
        var mnemonic = instruction.GetBits(5, 6) switch
        {
            0b000000 => isUnsigned ? Arm64Mnemonic.UMAX : Arm64Mnemonic.SMAX,
            0b000001 => isUnsigned ? Arm64Mnemonic.UMIN : Arm64Mnemonic.SMIN,
            //There are no bytes in floating-point, that size stands for BF16
            0b001000 when size == 0 => isMinimum ? Arm64Mnemonic.BFMIN : Arm64Mnemonic.BFMAX,
            0b001000 => isMinimum ? Arm64Mnemonic.FMIN : Arm64Mnemonic.FMAX,
            0b001001 when size == 0 => isMinimum ? Arm64Mnemonic.BFMINNM : Arm64Mnemonic.BFMAXNM,
            0b001001 => isMinimum ? Arm64Mnemonic.FMINNM : Arm64Mnemonic.FMAXNM,
            0b001010 when size != 0 && hasSecondGroup => isMinimum ? Arm64Mnemonic.FAMIN : Arm64Mnemonic.FAMAX,
            0b001100 when !isMinimum => size == 0 ? Arm64Mnemonic.BFSCALE : Arm64Mnemonic.FSCALE,
            0b010001 => isUnsigned ? Arm64Mnemonic.URSHL : Arm64Mnemonic.SRSHL,
            0b011000 when !isUnsigned && !hasSecondGroup => Arm64Mnemonic.ADD,
            0b100000 when !isUnsigned => Arm64Mnemonic.SQDMULH,
            _ => Arm64Mnemonic.INVALID,
        };
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var isFloatingPoint = instruction.GetBits(8, 2) == 0b01;
        var arrangement = isFloatingPoint && size == 0 ? Arm64ArrangementSpecifier.H : Arm64SveUtils.ToArrangement(size);
        var count = instruction.TestBit(11) ? 4 : 2;
        var zdn = instruction.GetBits(1, 4) << 1;
        var zm = instruction.GetBits(16, 5);

        //A single vector can only be one of the first 16
        if (!IsAligned(zdn, count) || (hasSecondGroup ? !IsAligned(zm, count) : zm > 15))
            return Arm64Instruction.Undefined;

        var group = CreateGroup(zdn, count, arrangement);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = group,
            Op1 = group,
            Op2 = hasSecondGroup ? CreateGroup(zm, count, arrangement) : Arm64Operand.FromRegister(Arm64Register.Z0 + (int)zm, arrangement),
        };
    }

    /// <summary>
    /// Multiplies a group by one vector (bit 11 set) or by another group (bit 10 set).
    /// </summary>
    private static Arm64Instruction DisassembleMultiplication(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var hasSecondGroup = instruction.TestBit(10);
        var count = instruction.TestBit(16) ? 4 : 2;
        var zd = instruction.GetBits(0, 5);
        var zn = instruction.GetBits(5, 5);

        //A single vector can only be one of the first 16
        var zm = instruction.GetBits(17, 4);
        if (hasSecondGroup)
            zm <<= 1;
        if (!IsAligned(zd, count) || !IsAligned(zn, count) || hasSecondGroup && !IsAligned(zm, count))
            return Arm64Instruction.Undefined;

        //The size of bytes stands for BF16
        var arrangement = size == 0 ? Arm64ArrangementSpecifier.H : Arm64SveUtils.ToArrangement(size);
        return new()
        {
            Mnemonic = size == 0 ? Arm64Mnemonic.BFMUL : Arm64Mnemonic.FMUL,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, count, arrangement),
            Op1 = CreateGroup(zn, count, arrangement),
            Op2 = hasSecondGroup ? CreateGroup(zm, count, arrangement) : Arm64Operand.FromRegister(Arm64Register.Z0 + (int)zm, arrangement),
        };
    }

    private static Arm64Instruction DisassembleClamp(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var isInteger = instruction.TestBit(10);
        var count = instruction.TestBit(11) ? 4 : 2;
        var zd = instruction.GetBits(1, 4) << 1;
        if (!IsAligned(zd, count) || !isInteger && instruction.TestBit(0))
            return Arm64Instruction.Undefined;

        Arm64Mnemonic mnemonic;
        if (isInteger)
            mnemonic = instruction.TestBit(0) ? Arm64Mnemonic.UCLAMP : Arm64Mnemonic.SCLAMP;
        else
            mnemonic = size == 0 ? Arm64Mnemonic.BFCLAMP : Arm64Mnemonic.FCLAMP;

        var arrangement = !isInteger && size == 0 ? Arm64ArrangementSpecifier.H : Arm64SveUtils.ToArrangement(size);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, count, arrangement),
            Op1 = Arm64Operand.FromRegister(instruction.GetZ(5), arrangement),
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(16), arrangement),
        };
    }

    private static Arm64Instruction DisassemblePermuteOfTwoVectors(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var isQuadword = instruction.TestBit(10);
        if (isQuadword && size != 0)
            return Arm64Instruction.Undefined;

        var arrangement = isQuadword ? Arm64ArrangementSpecifier.Q : Arm64SveUtils.ToArrangement(size);
        return new()
        {
            Mnemonic = instruction.TestBit(0) ? Arm64Mnemonic.UZP : Arm64Mnemonic.ZIP,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(instruction.GetBits(1, 4) << 1, 2, arrangement),
            Op1 = Arm64Operand.FromRegister(instruction.GetZ(5), arrangement),
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(16), arrangement),
        };
    }

    private static Arm64Instruction DisassembleNarrowingShift(uint instruction)
    {
        var count = instruction.TestBit(11) ? 4 : 2;
        var isUnsigned = instruction.TestBit(5);
        bool isSignedToUnsigned;
        bool isInterleaving;
        int shift;
        Arm64ArrangementSpecifier destination;
        Arm64ArrangementSpecifier source;

        if (count == 2)
        {
            isSignedToUnsigned = instruction.TestBit(20);
            isInterleaving = false;
            shift = 16 - (int)instruction.GetBits(16, 4);
            destination = Arm64ArrangementSpecifier.H;
            source = Arm64ArrangementSpecifier.S;
        }
        else
        {
            //The highest set bit of the size tells how wide the elements are, the bits below it are part of the shift amount
            var size = instruction.GetBits(22, 2);
            if (size == 0)
                return Arm64Instruction.Undefined;

            isSignedToUnsigned = instruction.TestBit(6);
            isInterleaving = instruction.TestBit(10);
            shift = size == 1 ? 32 - (int)instruction.GetBits(16, 5) : 64 - (int)(instruction.GetBits(22, 1) << 5 | instruction.GetBits(16, 5));
            destination = size == 1 ? Arm64ArrangementSpecifier.B : Arm64ArrangementSpecifier.H;
            source = size == 1 ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.D;
        }

        if (isSignedToUnsigned && isUnsigned)
            return Arm64Instruction.Undefined;

        Arm64Mnemonic mnemonic;
        if (isSignedToUnsigned)
            mnemonic = isInterleaving ? Arm64Mnemonic.SQRSHRUN : Arm64Mnemonic.SQRSHRU;
        else if (isUnsigned)
            mnemonic = isInterleaving ? Arm64Mnemonic.UQRSHRN : Arm64Mnemonic.UQRSHR;
        else
            mnemonic = isInterleaving ? Arm64Mnemonic.SQRSHRN : Arm64Mnemonic.SQRSHR;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), destination),
            Op1 = CreateGroup(GetNarrowedGroup(instruction, count), count, source),
            Op2 = Arm64Operand.FromImmediate(shift),
        };
    }

    private static Arm64Instruction DisassembleUnary(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        switch (instruction.GetBits(16, 5))
        {
            case 0b00000 when size == 0b10:
                return CreateWidening(instruction, instruction.TestBit(0) ? Arm64Mnemonic.FCVTL : Arm64Mnemonic.FCVT, 2, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H);
            case 0b00000 when size == 0b00:
                return CreateNarrowing(instruction, instruction.TestBit(5) ? Arm64Mnemonic.FCVTN : Arm64Mnemonic.FCVT, 2, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S);
            case 0b00000 when size == 0b01:
                return CreateNarrowing(instruction, instruction.TestBit(5) ? Arm64Mnemonic.BFCVTN : Arm64Mnemonic.BFCVT, 2, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S);
            case 0b00001 or 0b10001 when size == 0b00:
                return CreateSameSize(instruction, instruction.TestBit(5) ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS);
            case 0b00010 or 0b10010 when size == 0b00:
                return CreateSameSize(instruction, instruction.TestBit(5) ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF);
            case 0b01000 or 0b11000 when size == 0b10 && !instruction.TestBit(5):
                return CreateSameSize(instruction, Arm64Mnemonic.FRINTN);
            case 0b01001 or 0b11001 when size == 0b10 && !instruction.TestBit(5):
                return CreateSameSize(instruction, Arm64Mnemonic.FRINTP);
            case 0b01010 or 0b11010 when size == 0b10 && !instruction.TestBit(5):
                return CreateSameSize(instruction, Arm64Mnemonic.FRINTM);
            case 0b01100 or 0b11100 when size == 0b10 && !instruction.TestBit(5):
                return CreateSameSize(instruction, Arm64Mnemonic.FRINTA);
            case 0b00011 when size <= 0b01:
                return CreateNarrowing(instruction, GetSaturatingConversion(size == 0b01, instruction.TestBit(5), false), 2, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S);
            //Conversions to and from 8-bit floating-point numbers
            case 0b00100 when size <= 0b01 && !instruction.TestBit(5):
                return CreateNarrowing(instruction, size == 0b01 ? Arm64Mnemonic.BFCVT : Arm64Mnemonic.FCVT, 2, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.H);
            case 0b10100 when size == 0b00 && !instruction.TestBit(6):
                return CreateNarrowing(instruction, instruction.TestBit(5) ? Arm64Mnemonic.FCVTN : Arm64Mnemonic.FCVT, 4, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.S);
            case 0b00110:
                return CreateWidening(instruction, GetEightBitWidening(size, instruction.TestBit(0)), 2, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B);
            case 0b10011:
                return CreateNarrowing(
                    instruction,
                    GetSaturatingConversion(instruction.TestBit(22), instruction.TestBit(5), instruction.TestBit(6)),
                    4,
                    size < 0b10 ? Arm64ArrangementSpecifier.B : Arm64ArrangementSpecifier.H,
                    size < 0b10 ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.D);
            case 0b00101 or 0b10101 when size != 0b00:
                return CreateWidening(
                    instruction,
                    instruction.TestBit(0) ? Arm64Mnemonic.UUNPK : Arm64Mnemonic.SUNPK,
                    instruction.TestBit(20) ? 4 : 2,
                    Arm64SveUtils.ToArrangement(size),
                    Arm64SveUtils.ToArrangement(size - 1));
            case 0b10110:
                return DisassemblePermuteOfFourVectors(instruction, Arm64SveUtils.ToArrangement(size));
            case 0b10111 when size == 0b00:
                return DisassemblePermuteOfFourVectors(instruction, Arm64ArrangementSpecifier.Q);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// The 1 and 2 in the names stand for two 8-bit formats, which FPMR selects.
    /// </summary>
    private static Arm64Mnemonic GetEightBitWidening(uint opcode, bool isInterleaving) => opcode switch
    {
        0b00 => isInterleaving ? Arm64Mnemonic.F1CVTL : Arm64Mnemonic.F1CVT,
        0b01 => isInterleaving ? Arm64Mnemonic.BF1CVTL : Arm64Mnemonic.BF1CVT,
        0b10 => isInterleaving ? Arm64Mnemonic.F2CVTL : Arm64Mnemonic.F2CVT,
        _ => isInterleaving ? Arm64Mnemonic.BF2CVTL : Arm64Mnemonic.BF2CVT,
    };

    private static Arm64Mnemonic GetSaturatingConversion(bool isSignedToUnsigned, bool isUnsigned, bool isInterleaving)
    {
        if (isSignedToUnsigned && isUnsigned)
            return Arm64Mnemonic.INVALID;
        if (isSignedToUnsigned)
            return isInterleaving ? Arm64Mnemonic.SQCVTUN : Arm64Mnemonic.SQCVTU;
        if (isUnsigned)
            return isInterleaving ? Arm64Mnemonic.UQCVTN : Arm64Mnemonic.UQCVT;
        return isInterleaving ? Arm64Mnemonic.SQCVTN : Arm64Mnemonic.SQCVT;
    }

    /// <summary>
    /// A conversion from a group of vectors into a single one with narrower elements.
    /// </summary>
    private static Arm64Instruction CreateNarrowing(uint instruction, Arm64Mnemonic mnemonic, int count, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), destination),
            Op1 = CreateGroup(GetNarrowedGroup(instruction, count), count, source),
        };
    }

    /// <summary>
    /// The first register of a group that is narrowed into one vector. With four of them, bit 6 is part of the opcode.
    /// </summary>
    private static uint GetNarrowedGroup(uint instruction, int count) => count == 4 ? instruction.GetBits(7, 3) << 2 : instruction.GetBits(6, 4) << 1;

    /// <summary>
    /// A conversion from one or two vectors into a group of twice as many with wider elements. Bit 0 is part of the opcode.
    /// </summary>
    private static Arm64Instruction CreateWidening(uint instruction, Arm64Mnemonic mnemonic, int count, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source)
    {
        var zd = instruction.GetBits(1, 4) << 1;
        var zn = instruction.GetBits(5, 5);
        if (!IsAligned(zd, count) || !IsAligned(zn, count / 2))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, count, destination),
            Op1 = count == 4 ? CreateGroup(zn, 2, source) : Arm64Operand.FromRegister(Arm64Register.Z0 + (int)zn, source),
        };
    }

    /// <summary>
    /// A conversion or rounding of single-precision elements from one group to another. Bit 5 is part of the opcode.
    /// </summary>
    private static Arm64Instruction CreateSameSize(uint instruction, Arm64Mnemonic mnemonic)
    {
        var count = instruction.TestBit(20) ? 4 : 2;
        var zd = instruction.GetBits(0, 5);
        var zn = instruction.GetBits(6, 4) << 1;
        if (!IsAligned(zd, count) || !IsAligned(zn, count))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, count, Arm64ArrangementSpecifier.S),
            Op1 = CreateGroup(zn, count, Arm64ArrangementSpecifier.S),
        };
    }

    private static Arm64Instruction DisassemblePermuteOfFourVectors(uint instruction, Arm64ArrangementSpecifier arrangement)
    {
        var zd = instruction.GetBits(2, 3) << 2;
        var zn = instruction.GetBits(5, 5);
        if (instruction.TestBit(0) || !IsAligned(zn, 4))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = instruction.TestBit(1) ? Arm64Mnemonic.UZP : Arm64Mnemonic.ZIP,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = CreateGroup(zd, 4, arrangement),
            Op1 = CreateGroup(zn, 4, arrangement),
        };
    }
}
