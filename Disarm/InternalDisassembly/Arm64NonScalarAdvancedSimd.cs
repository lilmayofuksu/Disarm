namespace Disarm.InternalDisassembly;

internal static class Arm64NonScalarAdvancedSimd
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op0 = (instruction >> 28) & 0b1111;
        var op1 = (instruction >> 23) & 0b11;
        var op2 = (instruction >> 19) & 0b1111;
        var op3 = (instruction >> 10) & 0b1_1111_1111;

        var op1Hi = (op1 >> 1) == 1;
        var op2UpperHalf = op2 >> 2;
        var op3Lo = (op3 & 1) == 1;

        if (op1 >> 1 == 1)
        {
            if (op1 == 0b11)
                return Arm64Instruction.Undefined;

            return op2 == 0 ? AdvancedSimdModifiedImmediate(instruction) : AdvancedSimdShiftByImmediate(instruction);
        }

        if (op1 == 0 && op2UpperHalf == 0 && (op3 & 0b100001) == 1)
            return AdvancedSimdCopy(instruction);

        if ((op0 & 0b1011) == 0 && !op1Hi && (op2UpperHalf & 1) == 0)
        {
            var test = op3 & 0b100011;
            if (test == 0)
                return AdvancedSimdTableLookup(instruction);
            if (test == 0b10)
                return AdvancedSimdPermute(instruction);
        }

        if ((op0 & 0b1011) == 0b10 && !op1Hi && (op2UpperHalf & 1) == 0)
        {
            if ((op3 & 0b100001) == 0)
                return AdvancedSimdExtract(instruction);
        }

        if (op1 == 0 && op2UpperHalf == 0 && (op3 & 0b100001) == 1)
            return AdvancedSimdCopy(instruction);

        //Ok, now all the remaining define op0 as 0xx0 and op1 as 0x so there is no point checking either

        if (op2 == 0b1111 && (op3 & 0b1_1000_0011) == 0b10)
            return AdvancedSimdTwoRegisterMiscFp16(instruction);

        if (op2 is 0b0100 or 0b1100 && (op3 & 0b110000011) == 0b10)
            return AdvancedSimdTwoRegisterMisc(instruction);

        if (op2 is 0b0110 or 0b1110 && (op3 & 0b110000011) == 0b10)
            return AdvancedSimdAcrossLanes(instruction);

        return Arm64Instruction.Undefined;
    }

    private static Arm64Instruction AdvancedSimdModifiedImmediate(uint instruction)
    {
        //Let's play the alphabet game I guess
        var qFlag = instruction.TestBit(30);
        var op = instruction.TestBit(29);
        var abc = (instruction >> 16) & 0b111;
        var cmode = (instruction >> 12) & 0b1111;
        var o2 = instruction.TestBit(11);
        var defgh = (instruction >> 5) & 0b1_1111;
        var rd = (int)instruction & 0b1_1111;

        var immediate = (long) (abc << 5 | defgh);

        //o2 is basically only valid when paired with !op and cmode == 1111 in which case it indicates a variant of fmov
        //conversely, if op is set and cmode is 1111 then this is only valid if o2 is set.

        if (op && o2)
            throw new Arm64UndefinedInstructionException("Advanced SIMD: modified immediate: op == 1 and o2 == 1");

        if (!qFlag && op && cmode == 0b1111 && !o2)
            throw new Arm64UndefinedInstructionException("Advanced SIMD: modified immediate: q == 0, op == 1, cmode == 1111 and o2 == 0");

        if (!op && o2 && !cmode.TestBit(3))
            throw new Arm64UndefinedInstructionException("Advanced SIMD: modified immediate: op == 0, o2 == 1 and high bit of cmode not set");

        if (!op && o2 && cmode.TestPattern(0b1100, 0b1000))
            throw new Arm64UndefinedInstructionException("Advanced SIMD: modified immediate: op == 0, o2 == 1 and cmode matches 10xx");

        if (!op && o2 && cmode.TestPattern(0b1110, 0b1100))
            throw new Arm64UndefinedInstructionException("Advanced SIMD: modified immediate: op == 0, o2 == 1 and cmode matches 110x");

        //That's all the undefined cases, now for the actual decoding
        //There's only really 5 different mnemonics (movi, orr, fmov, mvni, bic) but they seem to follow no pattern
        //for movi, op indicates shifted (0) vs not shifted (1)
        //when not shifted, q indicates scalar (0) vs vector (1)
        //mvni is always shifted

        //easiest is just to brute force this to be honest

        Arm64ArrangementSpecifier arrangement;

        if (cmode == 0b1111)
        {
            //Some variant of FMOV
            //Either:
            //  op         => (vector, imm), double precision
            //  !op && !o2 => (vector, imm), single precision
            //  !op && o2  => (vector, imm), half precision

            arrangement = op
                ? Arm64ArrangementSpecifier.TwoD //Double precision
                : o2
                    ? qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH //Half precision
                    : qFlag
                        ? Arm64ArrangementSpecifier.FourS
                        : Arm64ArrangementSpecifier.TwoS; //Single precision

            var convertedImmediate = Arm64CommonUtils.AdvancedSimdExpandImmediate(op, (byte)cmode, (byte) immediate);
            
            return new()
            {
                Mnemonic = Arm64Mnemonic.FMOV,
                Op0Kind = Arm64OperandKind.Register,
                Op0Reg = Arm64Register.V0 + rd,
                Op0Arrangement = arrangement,
                Op1Kind = Arm64OperandKind.Immediate,
                Op1Imm = (long)convertedImmediate,
                MnemonicCategory = Arm64MnemonicCategory.SimdConstantToRegister,
            };
        }

        Arm64Mnemonic mnemonic;
        int shiftAmount;
        var baseReg = Arm64Register.V0;

        if (!op)
        {
            //movi
            if (cmode.TestPattern(0b1001, 0))
                //32-bit shifted imm
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, 8 * (int) ((cmode >> 1) & 0b11)); //0/8/16/24
            else if (cmode.TestPattern(0b1101, 0b1000))
                //16-bit shifted imm
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH, cmode.TestBit(1) ? 8 : 0);
            else if (cmode.TestPattern(0b1110, 0b1100))
                //32-bit shifting ones
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, cmode.TestBit(0) ? 16 : 8);
            else if (cmode == 0b1110)
                //8-bit
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, qFlag ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB, 0);
            //orr
            else if (cmode.TestPattern(0b1001, 0b0001))
                //32-bit
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.ORR, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, 8 * (int) ((cmode >> 1) & 0b11)); //0/8/16/24
            else if (cmode.TestPattern(0b1101, 0b1001))
                //16-bit
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.ORR, qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH, cmode.TestBit(1) ? 8 : 0);
            else
                throw new("Impossible cmode");
        }
        else
        {
            //mvni
            if (cmode.TestPattern(0b1001, 0))
                //32-bit shifted imm
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MVNI, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, 8 * (int) ((cmode >> 1) & 0b11)); //0/8/16/24
            else if (cmode.TestPattern(0b1101, 0b1000))
                //16-bit shifted imm
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MVNI, qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH, cmode.TestBit(1) ? 8 : 0);
            else if (cmode.TestPattern(0b1110, 0b1100))
                //32-bit shifting ones
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MVNI, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, cmode.TestBit(0) ? 16 : 8);
            //bic
            else if (cmode.TestPattern(0b1001, 0b0001))
                //32-bit
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.BIC, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS, 8 * (int) ((cmode >> 1) & 0b11)); //0/8/16/24
            else if (cmode.TestPattern(0b1101, 0b1001))
                //16-bit
                (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.BIC, qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH, cmode.TestBit(1) ? 8 : 0);
            //movi
            else if (cmode == 0b1110)
            {
                immediate = (long) Arm64CommonUtils.AdvancedSimdExpandImmediate(op, (byte)cmode, (byte) immediate);
                if (qFlag)
                    (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, Arm64ArrangementSpecifier.TwoD, 0);
                else
                {
                    //64-bit scalar
                    baseReg = Arm64Register.D0;
                    (mnemonic, arrangement, shiftAmount) = (Arm64Mnemonic.MOVI, Arm64ArrangementSpecifier.None, 0);
                }
            }
            else
                throw new("Impossible cmode");
        }

        return new()
        {
            Mnemonic = mnemonic,
            Op0Kind = Arm64OperandKind.Register,
            Op0Reg = baseReg + rd,
            Op0Arrangement = arrangement,
            Op1Kind = Arm64OperandKind.Immediate,
            Op1Imm = immediate,
            Op2Kind = shiftAmount > 0 ? Arm64OperandKind.Immediate : Arm64OperandKind.None,
            Op2Imm = shiftAmount,
            Op2ShiftType = shiftAmount > 0 ? Arm64ShiftType.LSL : Arm64ShiftType.NONE,
            MnemonicCategory = Arm64MnemonicCategory.SimdConstantToRegister,
        };
    }

    private static Arm64Instruction AdvancedSimdShiftByImmediate(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
        };
    }

    private static Arm64Instruction AdvancedSimdCopy(uint instruction)
    {
        var qFlag = instruction.TestBit(30);
        var op = instruction.TestBit(29);
        var imm5 = ((instruction >> 16) & 0b1_1111);
        var imm4 = ((instruction >> 11) & 0b1111);
        var rn = (byte) ((instruction >> 5) & 0b1_1111);
        var rd = (byte) (instruction & 0b1_1111);
        
        if((imm5 & 0b1111) == 0)
            throw new Arm64UndefinedInstructionException("AdvancedSimdCopy: bottom 4 bits of imm5 must not be zero");
        
        if(op && !qFlag)
            throw new Arm64UndefinedInstructionException("AdvancedSimdCopy: op must be zero when qFlag is zero");

        if (op && qFlag)
        {
            //INS (element).
            Arm64VectorElementWidth width;
            uint index1;
            uint index2;
            
            if(imm5.TestBit(0))
                (width, index1, index2) = (Arm64VectorElementWidth.B, imm5 >> 1, imm4 & 0b1111);
            else if(imm5.TestBit(1))
                (width, index1, index2) = (Arm64VectorElementWidth.H, imm5 >> 2, (imm4 >> 1) & 0b111);
            else if(imm5.TestBit(2))
                (width, index1, index2) = (Arm64VectorElementWidth.S, imm5 >> 3, (imm4 >> 2) & 0b11);
            else
                (width, index1, index2) = (Arm64VectorElementWidth.D, imm5 >> 4, (imm4 >> 3) & 0b1);

            return new()
            {
                Mnemonic = Arm64Mnemonic.INS,
                Op0Kind = Arm64OperandKind.VectorRegisterElement,
                Op0Reg = Arm64Register.V0 + rd,
                Op0VectorElement = new Arm64VectorElement(width, (int)index1),
                Op1Kind = Arm64OperandKind.VectorRegisterElement,
                Op1Reg = Arm64Register.V0 + rn,
                Op1VectorElement = new Arm64VectorElement(width, (int)index2),
                MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            };
        }

        var mnemonic = imm4 switch
        {
            0b0000 => Arm64Mnemonic.DUP, //DUP (element)
            0b0001 => Arm64Mnemonic.DUP, //DUP (general)
            0b0101 => Arm64Mnemonic.SMOV,
            0b0111 => Arm64Mnemonic.UMOV,
            0b0011 when qFlag => Arm64Mnemonic.INS, //INS (general)
            _ => throw new Arm64UndefinedInstructionException($"AdvancedSimdCopy: imm4 0x{imm4:X} is reserved")
        };

        if (mnemonic == Arm64Mnemonic.DUP)
        {
            Arm64VectorElementWidth elementWidth;
            uint elementIndex;
            Arm64ArrangementSpecifier arrangement;

            if (imm5.TestBit(0))
                (elementWidth, elementIndex, arrangement) = (Arm64VectorElementWidth.B, imm5 >> 1, qFlag ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB);
            else if (imm5.TestBit(1))
                (elementWidth, elementIndex, arrangement) = (Arm64VectorElementWidth.H, imm5 >> 2, qFlag ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH);
            else if (imm5.TestBit(2))
                (elementWidth, elementIndex, arrangement) = (Arm64VectorElementWidth.S, imm5 >> 3, qFlag ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS);
            else if (imm5.TestBit(3) && qFlag)
                (elementWidth, elementIndex, arrangement) = (Arm64VectorElementWidth.D, imm5 >> 4, Arm64ArrangementSpecifier.TwoD);
            else
                throw new Arm64UndefinedInstructionException("AdvancedSimdCopy: dup with 1d arrangement is reserved");

            if (imm4 == 0b0000)
                //DUP (element)
                return new()
                {
                    Mnemonic = Arm64Mnemonic.DUP,
                    Op0Kind = Arm64OperandKind.Register,
                    Op0Reg = Arm64Register.V0 + rd,
                    Op0Arrangement = arrangement,
                    Op1Kind = Arm64OperandKind.VectorRegisterElement,
                    Op1Reg = Arm64Register.V0 + rn,
                    Op1VectorElement = new(elementWidth, (int)elementIndex),
                    MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
                };

            //DUP (general)
            return new()
            {
                Mnemonic = Arm64Mnemonic.DUP,
                Op0Kind = Arm64OperandKind.Register,
                Op0Reg = Arm64Register.V0 + rd,
                Op0Arrangement = arrangement,
                Op1Kind = Arm64OperandKind.Register,
                Op1Reg = (elementWidth == Arm64VectorElementWidth.D ? Arm64Register.X0 : Arm64Register.W0) + rn,
                MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            };
        }

        if (mnemonic is Arm64Mnemonic.SMOV or Arm64Mnemonic.UMOV)
        {
            var isSigned = mnemonic == Arm64Mnemonic.SMOV;
            Arm64VectorElementWidth elementWidth;
            uint elementIndex;

            //smov: b/h to w or x, s to x only. umov: b/h/s to w, d to x only (and the wide b/h forms are reserved)
            if (imm5.TestBit(0) && (isSigned || !qFlag))
                (elementWidth, elementIndex) = (Arm64VectorElementWidth.B, imm5 >> 1);
            else if (imm5.TestBit(1) && (isSigned || !qFlag))
                (elementWidth, elementIndex) = (Arm64VectorElementWidth.H, imm5 >> 2);
            else if (imm5.TestBit(2) && (isSigned ? qFlag : !qFlag))
                (elementWidth, elementIndex) = (Arm64VectorElementWidth.S, imm5 >> 3);
            else if (imm5.TestBit(3) && !isSigned && qFlag)
                (elementWidth, elementIndex) = (Arm64VectorElementWidth.D, imm5 >> 4);
            else
                throw new Arm64UndefinedInstructionException($"AdvancedSimdCopy: reserved imm5/q combination for {mnemonic}");

            return new()
            {
                Mnemonic = mnemonic,
                Op0Kind = Arm64OperandKind.Register,
                Op0Reg = (qFlag ? Arm64Register.X0 : Arm64Register.W0) + rd,
                Op1Kind = Arm64OperandKind.VectorRegisterElement,
                Op1Reg = Arm64Register.V0 + rn,
                Op1VectorElement = new(elementWidth, (int)elementIndex),
                MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            };
        }

        //INS (general)
        {
            Arm64VectorElementWidth elementWidth;
            uint elementIndex;
            Arm64Register srcReg;

            if (imm5.TestBit(0))
                (elementWidth, elementIndex, srcReg) = (Arm64VectorElementWidth.B, imm5 >> 1, Arm64Register.W0 + rn);
            else if (imm5.TestBit(1))
                (elementWidth, elementIndex, srcReg) = (Arm64VectorElementWidth.H, imm5 >> 2, Arm64Register.W0 + rn);
            else if (imm5.TestBit(2))
                (elementWidth, elementIndex, srcReg) = (Arm64VectorElementWidth.S, imm5 >> 3, Arm64Register.W0 + rn);
            else
                (elementWidth, elementIndex, srcReg) = (Arm64VectorElementWidth.D, imm5 >> 4, Arm64Register.X0 + rn);

            return new()
            {
                Mnemonic = Arm64Mnemonic.INS,
                Op0Kind = Arm64OperandKind.VectorRegisterElement,
                Op0Reg = Arm64Register.V0 + rd,
                Op0VectorElement = new(elementWidth, (int)elementIndex),
                Op1Kind = Arm64OperandKind.Register,
                Op1Reg = srcReg,
                MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
            };
        }
    }

    private static Arm64Instruction AdvancedSimdTableLookup(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister, 
        };
    }

    private static Arm64Instruction AdvancedSimdPermute(uint instruction)
    {
        var q = instruction.TestBit(30);
        var size = (instruction >> 22) & 0b11;
        var rm = (int)(instruction >> 16) & 0b1_1111;
        var opcode = (instruction >> 12) & 0b111;
        var rn = (int)(instruction >> 5) & 0b1_1111;
        var rd = (int)instruction & 0b1_1111;

        var mnemonic = opcode switch
        {
            0b001 => Arm64Mnemonic.UZP1,
            0b010 => Arm64Mnemonic.TRN1,
            0b011 => Arm64Mnemonic.ZIP1,
            0b101 => Arm64Mnemonic.UZP2,
            0b110 => Arm64Mnemonic.TRN2,
            0b111 => Arm64Mnemonic.ZIP2,
            _ => throw new Arm64UndefinedInstructionException($"Advanced SIMD permute: opcode 0x{opcode:X} is unallocated")
        };

        var arrangement = size switch
        {
            0b00 => q ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB,
            0b01 => q ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH,
            0b10 => q ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS,
            0b11 when q => Arm64ArrangementSpecifier.TwoD,
            _ => throw new Arm64UndefinedInstructionException("Advanced SIMD permute: 1d arrangement is reserved")
        };

        return new()
        {
            Mnemonic = mnemonic,
            Op0Kind = Arm64OperandKind.Register,
            Op0Reg = Arm64Register.V0 + rd,
            Op0Arrangement = arrangement,
            Op1Kind = Arm64OperandKind.Register,
            Op1Reg = Arm64Register.V0 + rn,
            Op1Arrangement = arrangement,
            Op2Kind = Arm64OperandKind.Register,
            Op2Reg = Arm64Register.V0 + rm,
            Op2Arrangement = arrangement,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
        };
    }

    private static Arm64Instruction AdvancedSimdExtract(uint instruction)
    {
        var q = instruction.TestBit(30);
        var rm = (int)(instruction >> 16) & 0b1_1111;
        var imm4 = (instruction >> 11) & 0b1111;
        var rn = (int)(instruction >> 5) & 0b1_1111;
        var rd = (int)instruction & 0b1_1111;

        if (!q && imm4.TestBit(3))
            throw new Arm64UndefinedInstructionException("Advanced SIMD extract: imm4 bit 3 must be 0 for the 64-bit variant");

        var arrangement = q ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB;

        return new()
        {
            Mnemonic = Arm64Mnemonic.EXT,
            Op0Kind = Arm64OperandKind.Register,
            Op0Reg = Arm64Register.V0 + rd,
            Op0Arrangement = arrangement,
            Op1Kind = Arm64OperandKind.Register,
            Op1Reg = Arm64Register.V0 + rn,
            Op1Arrangement = arrangement,
            Op2Kind = Arm64OperandKind.Register,
            Op2Reg = Arm64Register.V0 + rm,
            Op2Arrangement = arrangement,
            Op3Kind = Arm64OperandKind.Immediate,
            Op3Imm = imm4,
            MnemonicCategory = Arm64MnemonicCategory.SimdRegisterToRegister,
        };
    }

    private static Arm64Instruction AdvancedSimdTwoRegisterMiscFp16(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.Unspecified, //Could be convert to/from float, or fp comparison, or fp math
        };
    }

    private static Arm64Instruction AdvancedSimdTwoRegisterMisc(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.Unspecified, //could be comparison, math, general data processing, or comparison
        };
    }

    private static Arm64Instruction AdvancedSimdAcrossLanes(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath, 
        };
    }
}
