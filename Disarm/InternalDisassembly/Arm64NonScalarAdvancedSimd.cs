namespace Disarm.InternalDisassembly;

/// <summary>
/// The vector instructions that don't do arithmetic on three registers, or on two and an element. Those are in <see cref="Arm64VectorArithmetic"/>.
/// </summary>
internal static class Arm64NonScalarAdvancedSimd
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(24))
        {
            if (instruction.TestBit(23))
                return Arm64Instruction.Undefined;

            return instruction.GetBits(19, 4) == 0 ? AdvancedSimdModifiedImmediate(instruction) : AdvancedSimdShiftByImmediate(instruction);
        }

        if (instruction.TestBit(21))
        {
            return instruction.GetBits(17, 4) switch
            {
                0b0000 => AdvancedSimdTwoRegisterMisc(instruction),
                0b0100 => CryptoAes(instruction),
                0b1000 => AdvancedSimdAcrossLanes(instruction),
                0b1100 => AdvancedSimdTwoRegisterMiscFp16(instruction),
                _ => Arm64Instruction.Undefined,
            };
        }

        if (instruction.TestBit(10))
            return AdvancedSimdCopy(instruction);

        if (instruction.TestBit(15))
            return Arm64Instruction.Undefined;

        if (instruction.TestBit(29))
            return AdvancedSimdExtract(instruction);

        return instruction.TestBit(11) ? AdvancedSimdPermute(instruction) : AdvancedSimdTableLookup(instruction);
    }

    private static Arm64Instruction AdvancedSimdModifiedImmediate(uint instruction)
    {
        var q = instruction.TestBit(30);
        var op = instruction.TestBit(29);
        var cmode = instruction.GetBits(12, 4);
        var o2 = instruction.TestBit(11);
        var imm8 = instruction.GetBits(16, 3) << 5 | instruction.GetBits(5, 5);

        if (cmode == 0b1111)
            return FloatingPointModifiedImmediate(instruction, q, op, o2, imm8);

        if (o2)
            return Arm64Instruction.Undefined;

        if (cmode == 0b1110)
        {
            return new()
            {
                Mnemonic = Arm64Mnemonic.MOVI,
                MnemonicCategory = Arm64MnemonicCategory.SimdConstantToRegister,
                Op0 = op && !q
                    ? Arm64Operand.FromRegister(Arm64Register.D0 + (int)instruction.GetBits(0, 5))
                    : GetVector(instruction, 0, op ? Arm64ArrangementSpecifier.TwoD : GetArrangement(0b00, q)),
                Op1 = Arm64Operand.FromImmediate(op ? ExpandToByteMask(imm8) : imm8),
            };
        }

        uint size;
        int shiftAmount;
        var shiftType = Arm64ShiftType.LSL;
        var modifiesRegister = false;

        if (cmode >> 1 == 0b110)
        {
            size = 0b10;
            shiftType = Arm64ShiftType.MSL;
            shiftAmount = cmode.TestBit(0) ? 16 : 8;
        }
        else
        {
            size = cmode.TestBit(3) ? 0b01u : 0b10u;
            shiftAmount = 8 * (int)(cmode.TestBit(3) ? cmode.GetBits(1, 1) : cmode.GetBits(1, 2));
            modifiesRegister = cmode.TestBit(0);
        }

        return new()
        {
            Mnemonic = modifiesRegister
                ? op ? Arm64Mnemonic.BIC : Arm64Mnemonic.ORR
                : op ? Arm64Mnemonic.MVNI : Arm64Mnemonic.MOVI,
            MnemonicCategory = modifiesRegister ? Arm64MnemonicCategory.SimdVectorMath : Arm64MnemonicCategory.SimdConstantToRegister,
            Op0 = GetVector(instruction, 0, GetArrangement(size, q)),
            Op1 = shiftAmount == 0 ? Arm64Operand.FromImmediate(imm8) : Arm64Operand.FromShiftedImmediate(imm8, shiftType, shiftAmount),
        };
    }

    private static Arm64Instruction FloatingPointModifiedImmediate(uint instruction, bool q, bool op, bool o2, uint imm8)
    {
        //There is no double precision form with one element, nor one that also sets o2
        if (op && (o2 || !q))
            return Arm64Instruction.Undefined;

        var size = op ? 0b11u : o2 ? 0b01u : 0b10u;

        return new()
        {
            Mnemonic = Arm64Mnemonic.FMOV,
            MnemonicCategory = Arm64MnemonicCategory.SimdConstantToRegister,
            Op0 = GetVector(instruction, 0, GetArrangement(size, q)),
            Op1 = Arm64Operand.FromFloatingPointImmediate(ExpandToDouble(imm8)),
        };
    }

    /// <summary>
    /// Turns every bit into a byte of zeroes or ones.
    /// </summary>
    private static long ExpandToByteMask(uint imm8)
    {
        var mask = 0UL;
        for (var i = 0; i < 8; i++)
        {
            if (imm8.TestBit(i))
                mask |= 0xFFUL << (i * 8);
        }

        return (long)mask;
    }

    /// <summary>
    /// Expands abcdefgh to a double, a:NOT(b):bbbbbbbb:cdefgh followed by zeroes. The value is the same in the other precisions.
    /// </summary>
    private static double ExpandToDouble(uint imm8)
    {
        var sign = (ulong)(imm8 >> 7) << 63;
        var upperExponent = imm8.TestBit(6) ? 0x3FC0UL : 0x4000UL;
        var lowerExponentAndFraction = (ulong)(imm8 & 0b11_1111);
        return BitConverter.Int64BitsToDouble((long)(sign | (upperExponent | lowerExponentAndFraction) << 48));
    }

    private static Arm64Instruction AdvancedSimdShiftByImmediate(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var immh = instruction.GetBits(19, 4);
        var opcode = instruction.GetBits(11, 5);

        //The highest bit of immh is the element size, everything below it belongs to the amount
        var size = immh >= 0b1000 ? 0b11u : immh >= 0b0100 ? 0b10u : immh >= 0b0010 ? 0b01u : 0b00u;
        var encodedAmount = (int)instruction.GetBits(16, 7);
        var elementBits = 8 << (int)size;
        var leftAmount = encodedAmount - elementBits;
        var rightAmount = 2 * elementBits - encodedAmount;

        switch (opcode)
        {
            case 0b10000 or 0b10001 or 0b10010 or 0b10011:
                return ShiftRightNarrow(instruction, q, u, opcode, size, rightAmount);
            case 0b10100:
                return ShiftLeftLong(instruction, q, u, size, leftAmount);
            case 0b11100 or 0b11111 when size == 0b00:
                return Arm64Instruction.Undefined;
        }

        var mnemonic = opcode switch
        {
            0b00000 => u ? Arm64Mnemonic.USHR : Arm64Mnemonic.SSHR,
            0b00010 => u ? Arm64Mnemonic.USRA : Arm64Mnemonic.SSRA,
            0b00100 => u ? Arm64Mnemonic.URSHR : Arm64Mnemonic.SRSHR,
            0b00110 => u ? Arm64Mnemonic.URSRA : Arm64Mnemonic.SRSRA,
            0b01000 when u => Arm64Mnemonic.SRI,
            0b01010 => u ? Arm64Mnemonic.SLI : Arm64Mnemonic.SHL,
            0b01100 when u => Arm64Mnemonic.SQSHLU,
            0b01110 => u ? Arm64Mnemonic.UQSHL : Arm64Mnemonic.SQSHL,
            0b11100 => u ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF,
            0b11111 => u ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || IsSingleDoubleword(size, q))
            return Arm64Instruction.Undefined;

        var isLeftShift = opcode is 0b01010 or 0b01100 or 0b01110;
        var isConversion = opcode is 0b11100 or 0b11111;
        var arrangement = GetArrangement(size, q);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = isConversion ? Arm64MnemonicCategory.FloatingPointConversion : Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = Arm64Operand.FromImmediate(isLeftShift ? leftAmount : rightAmount),
        };
    }

    private static Arm64Instruction ShiftRightNarrow(uint instruction, bool q, bool u, uint opcode, uint size, int amount)
    {
        if (size == 0b11)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = opcode switch
            {
                0b10000 when u => q ? Arm64Mnemonic.SQSHRUN2 : Arm64Mnemonic.SQSHRUN,
                0b10000 => q ? Arm64Mnemonic.SHRN2 : Arm64Mnemonic.SHRN,
                0b10001 when u => q ? Arm64Mnemonic.SQRSHRUN2 : Arm64Mnemonic.SQRSHRUN,
                0b10001 => q ? Arm64Mnemonic.RSHRN2 : Arm64Mnemonic.RSHRN,
                0b10010 when u => q ? Arm64Mnemonic.UQSHRN2 : Arm64Mnemonic.UQSHRN,
                0b10010 => q ? Arm64Mnemonic.SQSHRN2 : Arm64Mnemonic.SQSHRN,
                _ when u => q ? Arm64Mnemonic.UQRSHRN2 : Arm64Mnemonic.UQRSHRN,
                _ => q ? Arm64Mnemonic.SQRSHRN2 : Arm64Mnemonic.SQRSHRN,
            },
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, GetArrangement(size, q)),
            Op1 = GetVector(instruction, 5, GetArrangement(size + 1, true)),
            Op2 = Arm64Operand.FromImmediate(amount),
        };
    }

    private static Arm64Instruction ShiftLeftLong(uint instruction, bool q, bool u, uint size, int amount)
    {
        if (size == 0b11)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = u
                ? q ? Arm64Mnemonic.USHLL2 : Arm64Mnemonic.USHLL
                : q ? Arm64Mnemonic.SSHLL2 : Arm64Mnemonic.SSHLL,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, GetArrangement(size + 1, true)),
            Op1 = GetVector(instruction, 5, GetArrangement(size, q)),
            Op2 = Arm64Operand.FromImmediate(amount),
        };
    }

    private static Arm64Instruction AdvancedSimdCopy(uint instruction)
    {
        var q = instruction.TestBit(30);
        var op = instruction.TestBit(29);
        var imm5 = instruction.GetBits(16, 5);
        var imm4 = instruction.GetBits(11, 4);

        if ((imm5 & 0b1111) == 0)
            return Arm64Instruction.Undefined;

        //The lowest bit that is set is the element size, everything above it is the index
        var size = imm5.TestBit(0) ? 0b00u : imm5.TestBit(1) ? 0b01u : imm5.TestBit(2) ? 0b10u : 0b11u;
        var index = imm5 >> ((int)size + 1);

        if (op)
        {
            if (!q)
                return Arm64Instruction.Undefined;

            return CreateCopy(Arm64Mnemonic.INS, GetElement(instruction, 0, size, index), GetElement(instruction, 5, size, imm4 >> (int)size));
        }

        switch (imm4)
        {
            case 0b0000 when !IsSingleDoubleword(size, q):
                return CreateCopy(Arm64Mnemonic.DUP, GetVector(instruction, 0, GetArrangement(size, q)), GetElement(instruction, 5, size, index));
            case 0b0001 when !IsSingleDoubleword(size, q):
                return CreateCopy(Arm64Mnemonic.DUP, GetVector(instruction, 0, GetArrangement(size, q)), GetGeneral(instruction, 5, size == 0b11));
            case 0b0011 when q:
                return CreateCopy(Arm64Mnemonic.INS, GetElement(instruction, 0, size, index), GetGeneral(instruction, 5, size == 0b11));
            //Sign extension needs a register that is larger than the element
            case 0b0101 when size < (q ? 0b11 : 0b10):
                return CreateCopy(Arm64Mnemonic.SMOV, GetGeneral(instruction, 0, q), GetElement(instruction, 5, size, index));
            //Zero extension to 64 bits is what a write to a W register does, so only doublewords go to X registers
            case 0b0111 when q == (size == 0b11):
                return CreateCopy(Arm64Mnemonic.UMOV, GetGeneral(instruction, 0, q), GetElement(instruction, 5, size, index));
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction CreateCopy(Arm64Mnemonic mnemonic, in Arm64Operand destination, in Arm64Operand source) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
        Op0 = destination,
        Op1 = source,
    };

    private static Arm64Instruction AdvancedSimdTableLookup(uint instruction)
    {
        if (instruction.GetBits(22, 2) != 0)
            return LookupTableRead(instruction);

        var arrangement = GetArrangement(0b00, instruction.TestBit(30));
        var firstTableRegister = Arm64Register.V0 + (int)instruction.GetBits(5, 5);
        var tableRegisterCount = (int)instruction.GetBits(13, 2) + 1;

        return new()
        {
            Mnemonic = instruction.TestBit(12) ? Arm64Mnemonic.TBX : Arm64Mnemonic.TBL,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = Arm64Operand.FromRegisterList(firstTableRegister, tableRegisterCount, Arm64ArrangementSpecifier.SixteenB),
            Op2 = GetVector(instruction, 16, arrangement),
        };
    }

    /// <summary>
    /// LUTI2 and LUTI4, which use a segment of a vector as packed indices of 2 or 4 bits into a table.
    /// </summary>
    private static Arm64Instruction LookupTableRead(uint instruction)
    {
        //The segment takes the upper bits of the opcode. The fewer it needs, the more of the lower ones are fixed.
        var (mnemonic, elementSize, tableRegisterCount, lowestSegmentBit) = instruction.GetBits(22, 2) switch
        {
            0b01 when instruction.TestBit(12) => (Arm64Mnemonic.LUTI4, 0b01u, 2, 13),
            0b01 when instruction.TestBit(13) => (Arm64Mnemonic.LUTI4, 0b00u, 1, 14),
            0b10 when instruction.TestBit(12) => (Arm64Mnemonic.LUTI2, 0b00u, 1, 13),
            0b11 => (Arm64Mnemonic.LUTI2, 0b01u, 1, 12),
            _ => (Arm64Mnemonic.INVALID, 0u, 0, 0),
        };

        if (mnemonic == Arm64Mnemonic.INVALID || !instruction.TestBit(30))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(elementSize, true);
        var segment = instruction.GetBits(lowestSegmentBit, 15 - lowestSegmentBit);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = Arm64Operand.FromRegisterList(Arm64Register.V0 + (int)instruction.GetBits(5, 5), tableRegisterCount, arrangement),
            Op2 = Arm64Operand.FromElement(Arm64Register.V0 + (int)instruction.GetBits(16, 5), Arm64ArrangementSpecifier.None, (int)segment),
        };
    }

    private static Arm64Instruction AdvancedSimdPermute(uint instruction)
    {
        var q = instruction.TestBit(30);
        var size = instruction.GetBits(22, 2);

        var mnemonic = instruction.GetBits(12, 3) switch
        {
            0b001 => Arm64Mnemonic.UZP1,
            0b010 => Arm64Mnemonic.TRN1,
            0b011 => Arm64Mnemonic.ZIP1,
            0b101 => Arm64Mnemonic.UZP2,
            0b110 => Arm64Mnemonic.TRN2,
            0b111 => Arm64Mnemonic.ZIP2,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || IsSingleDoubleword(size, q))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(size, q);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = GetVector(instruction, 16, arrangement),
        };
    }

    private static Arm64Instruction AdvancedSimdExtract(uint instruction)
    {
        var q = instruction.TestBit(30);
        var index = instruction.GetBits(11, 4);

        if (instruction.GetBits(22, 2) != 0 || !q && index.TestBit(3))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(0b00, q);

        return new()
        {
            Mnemonic = Arm64Mnemonic.EXT,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = GetVector(instruction, 16, arrangement),
            Op3 = Arm64Operand.FromImmediate(index),
        };
    }

    private static Arm64Instruction AdvancedSimdTwoRegisterMisc(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 5);

        switch (opcode)
        {
            case 0b00010 or 0b00110:
                return AddLongPairwise(instruction, q, u, size, opcode);
            case 0b10010 or 0b10011 or 0b10100:
                return NarrowOrShiftLong(instruction, q, u, size, opcode);
            case >= 0b01100:
                return FloatingPointTwoRegisterMisc(instruction, q, u, size, opcode);
        }

        var mnemonic = opcode switch
        {
            0b00000 when u => size <= 0b01 ? Arm64Mnemonic.REV32 : Arm64Mnemonic.INVALID,
            0b00000 when size != 0b11 => Arm64Mnemonic.REV64,
            0b00001 when !u && size == 0b00 => Arm64Mnemonic.REV16,
            0b00011 => u ? Arm64Mnemonic.USQADD : Arm64Mnemonic.SUQADD,
            0b00100 when size != 0b11 => u ? Arm64Mnemonic.CLZ : Arm64Mnemonic.CLS,
            0b00101 when size == 0b00 => u ? Arm64Mnemonic.NOT : Arm64Mnemonic.CNT,
            0b00101 when u && size == 0b01 => Arm64Mnemonic.RBIT,
            0b00111 => u ? Arm64Mnemonic.SQNEG : Arm64Mnemonic.SQABS,
            0b01000 => u ? Arm64Mnemonic.CMGE : Arm64Mnemonic.CMGT,
            0b01001 => u ? Arm64Mnemonic.CMLE : Arm64Mnemonic.CMEQ,
            0b01010 when !u => Arm64Mnemonic.CMLT,
            0b01011 => u ? Arm64Mnemonic.NEG : Arm64Mnemonic.ABS,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || IsSingleDoubleword(size, q))
            return Arm64Instruction.Undefined;

        //RBIT works on bytes, its size only tells it from NOT
        var arrangement = GetArrangement(mnemonic == Arm64Mnemonic.RBIT ? 0b00 : size, q);
        var isComparison = opcode is 0b01000 or 0b01001 or 0b01010;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = isComparison ? Arm64MnemonicCategory.SimdComparison : Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = isComparison ? Arm64Operand.FromImmediate(0) : default,
        };
    }

    private static Arm64Instruction AddLongPairwise(uint instruction, bool q, bool u, uint size, uint opcode)
    {
        if (size == 0b11)
            return Arm64Instruction.Undefined;

        var accumulates = opcode == 0b00110;

        return new()
        {
            Mnemonic = accumulates
                ? u ? Arm64Mnemonic.UADALP : Arm64Mnemonic.SADALP
                : u ? Arm64Mnemonic.UADDLP : Arm64Mnemonic.SADDLP,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, GetArrangement(size + 1, q)),
            Op1 = GetVector(instruction, 5, GetArrangement(size, q)),
        };
    }

    private static Arm64Instruction NarrowOrShiftLong(uint instruction, bool q, bool u, uint size, uint opcode)
    {
        if (size == 0b11)
            return Arm64Instruction.Undefined;

        var narrow = GetArrangement(size, q);
        var wide = GetArrangement(size + 1, true);

        if (opcode == 0b10011)
        {
            if (!u)
                return Arm64Instruction.Undefined;

            return new()
            {
                Mnemonic = q ? Arm64Mnemonic.SHLL2 : Arm64Mnemonic.SHLL,
                MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
                Op0 = GetVector(instruction, 0, wide),
                Op1 = GetVector(instruction, 5, narrow),
                Op2 = Arm64Operand.FromImmediate(8 << (int)size),
            };
        }

        return new()
        {
            Mnemonic = opcode switch
            {
                0b10010 when u => q ? Arm64Mnemonic.SQXTUN2 : Arm64Mnemonic.SQXTUN,
                0b10010 => q ? Arm64Mnemonic.XTN2 : Arm64Mnemonic.XTN,
                _ when u => q ? Arm64Mnemonic.UQXTN2 : Arm64Mnemonic.UQXTN,
                _ => q ? Arm64Mnemonic.SQXTN2 : Arm64Mnemonic.SQXTN,
            },
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, narrow),
            Op1 = GetVector(instruction, 5, wide),
        };
    }

    private static Arm64Instruction FloatingPointTwoRegisterMisc(uint instruction, bool q, bool u, uint size, uint opcode)
    {
        //The upper bit of size belongs to the opcode here, the lower one is the precision
        var isAlternative = size.TestBit(1);
        var isDouble = size.TestBit(0);

        if (opcode is 0b10110 or 0b10111)
            return ConvertPrecision(instruction, q, u, size, opcode);

        var mnemonic = GetFloatingPointMnemonic(u, isAlternative, opcode);
        if (mnemonic == Arm64Mnemonic.INVALID)
        {
            mnemonic = opcode switch
            {
                0b11100 when isAlternative && !isDouble => u ? Arm64Mnemonic.URSQRTE : Arm64Mnemonic.URECPE,
                0b11110 when !isAlternative => u ? Arm64Mnemonic.FRINT32X : Arm64Mnemonic.FRINT32Z,
                0b11111 when !isAlternative => u ? Arm64Mnemonic.FRINT64X : Arm64Mnemonic.FRINT64Z,
                _ => Arm64Mnemonic.INVALID,
            };
        }

        if (mnemonic == Arm64Mnemonic.INVALID || isDouble && !q)
            return Arm64Instruction.Undefined;

        return CreateFloatingPointTwoRegisterMisc(instruction, mnemonic, opcode, GetArrangement(isDouble ? 0b11u : 0b10u, q));
    }

    private static Arm64Instruction ConvertPrecision(uint instruction, bool q, bool u, uint size, uint opcode)
    {
        var lengthens = opcode == 0b10111;
        if (lengthens && u)
            return ConvertFromEightBit(instruction, q, size);

        var mnemonic = size switch
        {
            0b00 or 0b01 when lengthens => q ? Arm64Mnemonic.FCVTL2 : Arm64Mnemonic.FCVTL,
            0b00 or 0b01 when !lengthens && !u => q ? Arm64Mnemonic.FCVTN2 : Arm64Mnemonic.FCVTN,
            0b01 when !lengthens => q ? Arm64Mnemonic.FCVTXN2 : Arm64Mnemonic.FCVTXN,
            0b10 when !lengthens && !u => q ? Arm64Mnemonic.BFCVTN2 : Arm64Mnemonic.BFCVTN,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var narrowSize = size.TestBit(0) ? 0b10u : 0b01u;
        var narrow = GetArrangement(narrowSize, q);
        var wide = GetArrangement(narrowSize + 1, true);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion,
            Op0 = GetVector(instruction, 0, lengthens ? wide : narrow),
            Op1 = GetVector(instruction, 5, lengthens ? narrow : wide),
        };
    }

    /// <summary>
    /// The conversions of 8-bit numbers to half precision or BF16. There are two of each because FPMR selects two 8-bit formats at a time.
    /// </summary>
    private static Arm64Instruction ConvertFromEightBit(uint instruction, bool q, uint size) => new()
    {
        Mnemonic = size switch
        {
            0b00 => q ? Arm64Mnemonic.F1CVTL2 : Arm64Mnemonic.F1CVTL,
            0b01 => q ? Arm64Mnemonic.F2CVTL2 : Arm64Mnemonic.F2CVTL,
            0b10 => q ? Arm64Mnemonic.BF1CVTL2 : Arm64Mnemonic.BF1CVTL,
            _ => q ? Arm64Mnemonic.BF2CVTL2 : Arm64Mnemonic.BF2CVTL,
        },
        MnemonicCategory = Arm64MnemonicCategory.FloatingPointConversion,
        Op0 = GetVector(instruction, 0, Arm64ArrangementSpecifier.EightH),
        Op1 = GetVector(instruction, 5, GetArrangement(0b00, q)),
    };

    private static Arm64Instruction AdvancedSimdTwoRegisterMiscFp16(uint instruction)
    {
        if (!instruction.TestBit(22))
            return Arm64Instruction.Undefined;

        var opcode = instruction.GetBits(12, 5);
        var mnemonic = GetFloatingPointMnemonic(instruction.TestBit(29), instruction.TestBit(23), opcode);
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return CreateFloatingPointTwoRegisterMisc(instruction, mnemonic, opcode, GetArrangement(0b01, instruction.TestBit(30)));
    }

    private static Arm64Instruction CreateFloatingPointTwoRegisterMisc(uint instruction, Arm64Mnemonic mnemonic, uint opcode, Arm64ArrangementSpecifier arrangement)
    {
        var isComparison = opcode is 0b01100 or 0b01101 or 0b01110;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = isComparison
                ? Arm64MnemonicCategory.SimdComparison
                : IsIntegerConversion(mnemonic)
                    ? Arm64MnemonicCategory.FloatingPointConversion
                    : Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = isComparison ? Arm64Operand.FromFloatingPointImmediate(0) : default,
        };
    }

    /// <summary>
    /// The instructions that exist in all three precisions.
    /// </summary>
    private static Arm64Mnemonic GetFloatingPointMnemonic(bool u, bool isAlternative, uint opcode)
    {
        if (isAlternative)
        {
            return opcode switch
            {
                0b01100 => u ? Arm64Mnemonic.FCMGE : Arm64Mnemonic.FCMGT,
                0b01101 => u ? Arm64Mnemonic.FCMLE : Arm64Mnemonic.FCMEQ,
                0b01110 when !u => Arm64Mnemonic.FCMLT,
                0b01111 => u ? Arm64Mnemonic.FNEG : Arm64Mnemonic.FABS,
                0b11000 when !u => Arm64Mnemonic.FRINTP,
                0b11001 => u ? Arm64Mnemonic.FRINTI : Arm64Mnemonic.FRINTZ,
                0b11010 => u ? Arm64Mnemonic.FCVTPU : Arm64Mnemonic.FCVTPS,
                0b11011 => u ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS,
                0b11101 => u ? Arm64Mnemonic.FRSQRTE : Arm64Mnemonic.FRECPE,
                0b11111 when u => Arm64Mnemonic.FSQRT,
                _ => Arm64Mnemonic.INVALID,
            };
        }

        return opcode switch
        {
            0b11000 => u ? Arm64Mnemonic.FRINTA : Arm64Mnemonic.FRINTN,
            0b11001 => u ? Arm64Mnemonic.FRINTX : Arm64Mnemonic.FRINTM,
            0b11010 => u ? Arm64Mnemonic.FCVTNU : Arm64Mnemonic.FCVTNS,
            0b11011 => u ? Arm64Mnemonic.FCVTMU : Arm64Mnemonic.FCVTMS,
            0b11100 => u ? Arm64Mnemonic.FCVTAU : Arm64Mnemonic.FCVTAS,
            0b11101 => u ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF,
            _ => Arm64Mnemonic.INVALID,
        };
    }

    private static bool IsIntegerConversion(Arm64Mnemonic mnemonic) => mnemonic
        is Arm64Mnemonic.FCVTNS or Arm64Mnemonic.FCVTNU
        or Arm64Mnemonic.FCVTMS or Arm64Mnemonic.FCVTMU
        or Arm64Mnemonic.FCVTAS or Arm64Mnemonic.FCVTAU
        or Arm64Mnemonic.FCVTPS or Arm64Mnemonic.FCVTPU
        or Arm64Mnemonic.FCVTZS or Arm64Mnemonic.FCVTZU
        or Arm64Mnemonic.SCVTF or Arm64Mnemonic.UCVTF;

    private static Arm64Instruction AdvancedSimdAcrossLanes(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 5);

        if (opcode is 0b01100 or 0b01111)
            return FloatingPointAcrossLanes(instruction, q, u, size, opcode);

        var mnemonic = opcode switch
        {
            0b00011 => u ? Arm64Mnemonic.UADDLV : Arm64Mnemonic.SADDLV,
            0b01010 => u ? Arm64Mnemonic.UMAXV : Arm64Mnemonic.SMAXV,
            0b11010 => u ? Arm64Mnemonic.UMINV : Arm64Mnemonic.SMINV,
            0b11011 when !u => Arm64Mnemonic.ADDV,
            _ => Arm64Mnemonic.INVALID,
        };

        //Two elements are what the pairwise instructions are for
        if (mnemonic == Arm64Mnemonic.INVALID || size == 0b11 || size == 0b10 && !q)
            return Arm64Instruction.Undefined;

        var isLong = opcode == 0b00011;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetScalar(instruction, isLong ? size + 1 : size),
            Op1 = GetVector(instruction, 5, GetArrangement(size, q)),
        };
    }

    private static Arm64Instruction FloatingPointAcrossLanes(uint instruction, bool q, bool u, uint size, uint opcode)
    {
        //U is the precision here, half or single, and single needs four elements
        if (size.TestBit(0) || u && !q)
            return Arm64Instruction.Undefined;

        var isMinimum = size.TestBit(1);
        var elementSize = u ? 0b10u : 0b01u;

        return new()
        {
            Mnemonic = opcode == 0b01100
                ? isMinimum ? Arm64Mnemonic.FMINNMV : Arm64Mnemonic.FMAXNMV
                : isMinimum ? Arm64Mnemonic.FMINV : Arm64Mnemonic.FMAXV,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
            Op0 = GetScalar(instruction, elementSize),
            Op1 = GetVector(instruction, 5, GetArrangement(elementSize, q)),
        };
    }

    private static Arm64Instruction CryptoAes(uint instruction)
    {
        var isAllocated = instruction.TestBit(30) && !instruction.TestBit(29) && instruction.GetBits(22, 2) == 0;
        var mnemonic = instruction.GetBits(12, 5) switch
        {
            0b00100 => Arm64Mnemonic.AESE,
            0b00101 => Arm64Mnemonic.AESD,
            0b00110 => Arm64Mnemonic.AESMC,
            0b00111 => Arm64Mnemonic.AESIMC,
            _ => Arm64Mnemonic.INVALID,
        };

        if (!isAllocated || mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.SimdCryptographic,
            Op0 = GetVector(instruction, 0, Arm64ArrangementSpecifier.SixteenB),
            Op1 = GetVector(instruction, 5, Arm64ArrangementSpecifier.SixteenB),
        };
    }

    /// <summary>
    /// Whether a vector would be a single doubleword (1D), which most instructions only support in their scalar form.
    /// </summary>
    private static bool IsSingleDoubleword(uint size, bool q) => size == 0b11 && !q;

    private static Arm64ArrangementSpecifier GetArrangement(uint size, bool q) => size switch
    {
        0b00 => q ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB,
        0b01 => q ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH,
        0b10 => q ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS,
        _ => q ? Arm64ArrangementSpecifier.TwoD : Arm64ArrangementSpecifier.OneD,
    };

    private static Arm64Operand GetVector(uint instruction, int lowestBit, Arm64ArrangementSpecifier arrangement) =>
        Arm64Operand.FromRegister(Arm64Register.V0 + (int)instruction.GetBits(lowestBit, 5), arrangement);

    private static Arm64Operand GetElement(uint instruction, int lowestBit, uint size, uint index) => new()
    {
        Kind = Arm64OperandKind.VectorRegisterElement,
        Register = Arm64Register.V0 + (int)instruction.GetBits(lowestBit, 5),
        VectorElement = new(Arm64VectorElementWidth.B + (int)size, (int)index),
    };

    private static Arm64Operand GetGeneral(uint instruction, int lowestBit, bool is64Bit) =>
        Arm64Operand.FromRegister(is64Bit ? instruction.GetX(lowestBit) : instruction.GetW(lowestBit));

    private static Arm64Operand GetScalar(uint instruction, uint size)
    {
        var firstRegister = size switch
        {
            0b00 => Arm64Register.B0,
            0b01 => Arm64Register.H0,
            0b10 => Arm64Register.S0,
            _ => Arm64Register.D0,
        };

        return Arm64Operand.FromRegister(firstRegister + (int)instruction.GetBits(0, 5));
    }
}
