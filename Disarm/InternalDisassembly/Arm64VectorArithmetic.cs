namespace Disarm.InternalDisassembly;

/// <summary>
/// Vector instructions with three registers, or two and an element.
/// </summary>
internal static class Arm64VectorArithmetic
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(24))
            return AdvancedSimdVectorXIndexedElement(instruction);

        if (instruction.TestBit(21))
            return instruction.TestBit(10) ? AdvancedSimdThreeSame(instruction) : AdvancedSimdThreeDifferent(instruction);

        return instruction.TestBit(15) ? AdvancedSimdThreeRegExtension(instruction) : AdvancedSimdThreeSameFp16(instruction);
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }

    public static Arm64Instruction AdvancedSimdVectorXIndexedElement(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = (instruction >> 22) & 0b11;
        var l = instruction.TestBit(21);
        var m = instruction.TestBit(20);
        var rm = (int)(instruction >> 16) & 0b1111;
        var opcode = (instruction >> 12) & 0b1111;
        var h = instruction.TestBit(11);
        var rn = (int)(instruction >> 5) & 0b1_1111;
        var rd = (int)instruction & 0b1_1111;

        var mnemonic = u
            ? opcode switch
            {
                0b0000 => Arm64Mnemonic.MLA,
                0b0010 => q ? Arm64Mnemonic.UMLAL2 : Arm64Mnemonic.UMLAL,
                0b0100 => Arm64Mnemonic.MLS,
                0b0110 => q ? Arm64Mnemonic.UMLSL2 : Arm64Mnemonic.UMLSL,
                0b1001 => Arm64Mnemonic.FMULX,
                0b1010 => q ? Arm64Mnemonic.UMULL2 : Arm64Mnemonic.UMULL,
                0b1101 => Arm64Mnemonic.SQRDMLAH,
                0b1111 => Arm64Mnemonic.SQRDMLSH,
                _ => throw new Arm64UndefinedInstructionException($"Advanced SIMD vector x indexed element: unallocated U=1 opcode 0x{opcode:X}")
            }
            : opcode switch
            {
                0b0001 => Arm64Mnemonic.FMLA,
                0b0010 => q ? Arm64Mnemonic.SMLAL2 : Arm64Mnemonic.SMLAL,
                0b0011 => q ? Arm64Mnemonic.SQDMLAL2 : Arm64Mnemonic.SQDMLAL,
                0b0101 => Arm64Mnemonic.FMLS,
                0b0110 => q ? Arm64Mnemonic.SMLSL2 : Arm64Mnemonic.SMLSL,
                0b0111 => q ? Arm64Mnemonic.SQDMLSL2 : Arm64Mnemonic.SQDMLSL,
                0b1000 => Arm64Mnemonic.MUL,
                0b1001 => Arm64Mnemonic.FMUL,
                0b1010 => q ? Arm64Mnemonic.SMULL2 : Arm64Mnemonic.SMULL,
                0b1011 => q ? Arm64Mnemonic.SQDMULL2 : Arm64Mnemonic.SQDMULL,
                0b1100 => Arm64Mnemonic.SQDMULH,
                0b1101 => Arm64Mnemonic.SQRDMULH,
                _ => throw new Arm64UndefinedInstructionException($"Advanced SIMD vector x indexed element: unallocated U=0 opcode 0x{opcode:X}")
            };

        var isFp = mnemonic is Arm64Mnemonic.FMLA or Arm64Mnemonic.FMLS or Arm64Mnemonic.FMUL or Arm64Mnemonic.FMULX;

        //h element indices use m as their low bit and a 4-bit rm, s and d instead use m to extend rm to 5 bits
        Arm64VectorElementWidth elementWidth;
        int elementIndex;
        var rmFull = rm;

        if (isFp && size == 0b00)
            (elementWidth, elementIndex) = (Arm64VectorElementWidth.H, (h ? 4 : 0) | (l ? 2 : 0) | (m ? 1 : 0)); //fp16
        else if (isFp && size == 0b11)
        {
            if (l)
                throw new Arm64UndefinedInstructionException("Advanced SIMD vector x indexed element: L must be 0 for d elements");

            (elementWidth, elementIndex) = (Arm64VectorElementWidth.D, h ? 1 : 0);
            rmFull |= m ? 0b1_0000 : 0;
        }
        else if (!isFp && size == 0b01)
            (elementWidth, elementIndex) = (Arm64VectorElementWidth.H, (h ? 4 : 0) | (l ? 2 : 0) | (m ? 1 : 0));
        else if (size == 0b10)
        {
            (elementWidth, elementIndex) = (Arm64VectorElementWidth.S, (h ? 2 : 0) | (l ? 1 : 0));
            rmFull |= m ? 0b1_0000 : 0;
        }
        else
            throw new Arm64UndefinedInstructionException($"Advanced SIMD vector x indexed element: reserved size 0x{size:X} for {mnemonic}");

        var srcArrangement = elementWidth switch
        {
            Arm64VectorElementWidth.H => q ? Arm64ArrangementSpecifier.EightH : Arm64ArrangementSpecifier.FourH,
            Arm64VectorElementWidth.S => q ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoS,
            _ when !q => throw new Arm64UndefinedInstructionException("Advanced SIMD vector x indexed element: 1d arrangement is reserved"),
            _ => Arm64ArrangementSpecifier.TwoD,
        };

        //the widening ops read a narrow source but write double-width elements
        var isWidening = mnemonic is Arm64Mnemonic.SMLAL or Arm64Mnemonic.SMLAL2 or Arm64Mnemonic.SMLSL or Arm64Mnemonic.SMLSL2
            or Arm64Mnemonic.SMULL or Arm64Mnemonic.SMULL2 or Arm64Mnemonic.UMLAL or Arm64Mnemonic.UMLAL2
            or Arm64Mnemonic.UMLSL or Arm64Mnemonic.UMLSL2 or Arm64Mnemonic.UMULL or Arm64Mnemonic.UMULL2
            or Arm64Mnemonic.SQDMLAL or Arm64Mnemonic.SQDMLAL2 or Arm64Mnemonic.SQDMLSL or Arm64Mnemonic.SQDMLSL2
            or Arm64Mnemonic.SQDMULL or Arm64Mnemonic.SQDMULL2;

        var dstArrangement = isWidening
            ? size == 0b01 ? Arm64ArrangementSpecifier.FourS : Arm64ArrangementSpecifier.TwoD
            : srcArrangement;

        return new()
        {
            Mnemonic = mnemonic,
            Op0Kind = Arm64OperandKind.Register,
            Op0Reg = Arm64Register.V0 + rd,
            Op0Arrangement = dstArrangement,
            Op1Kind = Arm64OperandKind.Register,
            Op1Reg = Arm64Register.V0 + rn,
            Op1Arrangement = srcArrangement,
            Op2Kind = Arm64OperandKind.VectorRegisterElement,
            Op2Reg = Arm64Register.V0 + rmFull,
            Op2VectorElement = new(elementWidth, elementIndex),
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
        };
    }

    public static Arm64Instruction AdvancedSimdThreeSameFp16(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath, 
        };
    }

    public static Arm64Instruction AdvancedSimdThreeRegExtension(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath, 
        };
    }

    public static Arm64Instruction AdvancedSimdThreeDifferent(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = (instruction >> 22) & 0b11;
        var rm = (int)(instruction >> 16) & 0b1_1111;
        var opcode = (instruction >> 12) & 0b1111;
        var rn = (int)(instruction >> 5) & 0b1_1111;
        var rd = (int)instruction & 0b1_1111;

        if (opcode == 0b1111)
            throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: opcode == 1111");

        if (size == 0b11)
            throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: size = 11");

        Arm64Mnemonic mnemonic;
        if (u)
            mnemonic = opcode switch
            {
                0b0000 when q => Arm64Mnemonic.UADDL2,
                0b0000 => Arm64Mnemonic.UADDL,
                0b0001 when q => Arm64Mnemonic.UADDW2,
                0b0001 => Arm64Mnemonic.UADDW,
                0b0010 when q => Arm64Mnemonic.USUBL2,
                0b0010 => Arm64Mnemonic.USUBL,
                0b0011 when q => Arm64Mnemonic.USUBW2,
                0b0011 => Arm64Mnemonic.USUBW,
                0b0100 when q => Arm64Mnemonic.RADDHN2,
                0b0100 => Arm64Mnemonic.RADDHN,
                0b0101 when q => Arm64Mnemonic.UABAL2,
                0b0101 => Arm64Mnemonic.UABAL,
                0b0110 when q => Arm64Mnemonic.RSUBHN2,
                0b0110 => Arm64Mnemonic.RSUBHN,
                0b0111 when q => Arm64Mnemonic.UABDL2,
                0b0111 => Arm64Mnemonic.UABDL,
                0b1000 when q => Arm64Mnemonic.UMLAL2,
                0b1000 => Arm64Mnemonic.UMLAL,
                0b1001 => throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: U && opcode == 1001"),
                0b1010 when q => Arm64Mnemonic.UMLSL2,
                0b1010 => Arm64Mnemonic.UMLSL,
                0b1011 => throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: U && opcode == 1011"),
                0b1100 when q => Arm64Mnemonic.UMULL2,
                0b1100 => Arm64Mnemonic.UMULL,
                0b1101 => throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: U && opcode == 1101"),
                0b1110 => throw new Arm64UndefinedInstructionException("AdvancedSimdThreeSame: U && opcode == 1110"),
                _ => throw new("Impossible opcode")
            };
        else
            mnemonic = opcode switch
            {
                0b0000 when q => Arm64Mnemonic.SADDL2,
                0b0000 => Arm64Mnemonic.SADDL,
                0b0001 when q => Arm64Mnemonic.SADDW2,
                0b0001 => Arm64Mnemonic.SADDW,
                0b0010 when q => Arm64Mnemonic.SSUBL2,
                0b0010 => Arm64Mnemonic.SSUBL,
                0b0011 when q => Arm64Mnemonic.SSUBW2,
                0b0011 => Arm64Mnemonic.SSUBW,
                0b0100 when q => Arm64Mnemonic.ADDHN2,
                0b0100 => Arm64Mnemonic.ADDHN,
                0b0101 when q => Arm64Mnemonic.SABAL2,
                0b0101 => Arm64Mnemonic.SABAL,
                0b0110 when q => Arm64Mnemonic.SUBHN2,
                0b0110 => Arm64Mnemonic.SUBHN,
                0b0111 when q => Arm64Mnemonic.SABDL2,
                0b0111 => Arm64Mnemonic.SABDL,
                0b1000 when q => Arm64Mnemonic.SMLAL2,
                0b1000 => Arm64Mnemonic.SMLAL,
                0b1001 when q => Arm64Mnemonic.SQDMLAL2,
                0b1001 => Arm64Mnemonic.SQDMLAL,
                0b1010 when q => Arm64Mnemonic.SMLSL2,
                0b1010 => Arm64Mnemonic.SMLSL,
                0b1011 when q => Arm64Mnemonic.SQDMLSL2,
                0b1011 => Arm64Mnemonic.SQDMLSL,
                0b1100 when q => Arm64Mnemonic.SMULL2,
                0b1100 => Arm64Mnemonic.SMULL,
                0b1101 when q => Arm64Mnemonic.SQDMULL2,
                0b1101 => Arm64Mnemonic.SQDMULL,
                0b1110 when q => Arm64Mnemonic.PMULL2,
                0b1110 => Arm64Mnemonic.PMULL,
                _ => throw new("Impossible opcode")
            };

        var baseReg = Arm64Register.V0;
        var sizeOne = size switch
        {
            0b00 => Arm64ArrangementSpecifier.EightH,
            0b01 => Arm64ArrangementSpecifier.FourS,
            0b10 => Arm64ArrangementSpecifier.TwoD,
            _ => throw new("Impossible size"),
        };

        var sizeTwo = size switch
        {
            0b00 when q => Arm64ArrangementSpecifier.EightB,
            0b00 => Arm64ArrangementSpecifier.SixteenB,
            0b01 when q => Arm64ArrangementSpecifier.FourH,
            0b01 => Arm64ArrangementSpecifier.EightH,
            0b10 when q => Arm64ArrangementSpecifier.TwoS,
            0b10 => Arm64ArrangementSpecifier.FourS,
            _ => throw new("Impossible size"),
        };

        return new Arm64Instruction()
        {
            Mnemonic = mnemonic,
            Op0Kind = Arm64OperandKind.Register,
            Op1Kind = Arm64OperandKind.Register,
            Op2Kind = Arm64OperandKind.Register,
            Op0Reg = baseReg + rd,
            Op1Reg = baseReg + rn,
            Op2Reg = baseReg + rm,
            Op0Arrangement = sizeOne,
            Op1Arrangement = sizeTwo,
            Op2Arrangement = sizeTwo,
            MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
        };
    }

    public static Arm64Instruction AdvancedSimdThreeSame(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = (instruction >> 22) & 0b11;
        var rm = (int)((instruction >> 16) & 0b1_1111);
        var opcode = (instruction >> 11) & 0b1_1111;
        var rn = (int)((instruction >> 5) & 0b1_1111);
        var rd = (int)(instruction & 0b1_1111);

        var sizeHi = size.TestBit(1);

        Arm64Mnemonic mnemonic;

        if (u)
            mnemonic = opcode switch
            {
                0b00000 => Arm64Mnemonic.UHADD,
                0b00001 => Arm64Mnemonic.UQADD,
                0b00010 => Arm64Mnemonic.URHADD,
                0b00011 when size is 0b00 => Arm64Mnemonic.EOR,
                0b00011 when size is 0b01 => Arm64Mnemonic.BSL,
                0b00011 when size is 0b10 => Arm64Mnemonic.BIT,
                0b00011 => Arm64Mnemonic.BIF,
                0b00100 => Arm64Mnemonic.UHSUB,
                0b00101 => Arm64Mnemonic.UQSUB,
                0b00110 => Arm64Mnemonic.CMHI,
                0b00111 => Arm64Mnemonic.CMHS,
                0b01000 => Arm64Mnemonic.USHL,
                0b01001 => Arm64Mnemonic.UQSHL,
                0b01010 => Arm64Mnemonic.URSHL,
                0b01011 => Arm64Mnemonic.UQRSHL,
                0b01100 => Arm64Mnemonic.UMAX,
                0b01101 => Arm64Mnemonic.UMIN,
                0b01110 => Arm64Mnemonic.UABD,
                0b01111 => Arm64Mnemonic.UABA,
                0b10000 => Arm64Mnemonic.SUB,
                0b10001 => Arm64Mnemonic.CMEQ,
                0b10010 => Arm64Mnemonic.MLS,
                0b10011 => Arm64Mnemonic.PMUL,
                0b10100 => Arm64Mnemonic.UMAXP,
                0b10101 => Arm64Mnemonic.UMINP,
                0b10110 => Arm64Mnemonic.SQRDMULH,
                0b10111 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: U=1 opcode 0b10111 is unallocated"),
                0b11000 when !sizeHi => Arm64Mnemonic.FMAXNMP,
                0b11000 => Arm64Mnemonic.FMINNMP,
                0b11001 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: U=1 opcode 0b11001 is unallocated"),
                0b11010 when !sizeHi => Arm64Mnemonic.FADDP,
                0b11010 => Arm64Mnemonic.FABD,
                0b11011 when !sizeHi => Arm64Mnemonic.FMUL,
                0b11011 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: U=1 opcode 0b11011 with high size bit set"),
                0b11100 when !sizeHi => Arm64Mnemonic.FCMGE,
                0b11100 => Arm64Mnemonic.FCMGT,
                0b11101 when !sizeHi => Arm64Mnemonic.FACGE,
                0b11101 => Arm64Mnemonic.FACGT,
                0b11110 when !sizeHi => Arm64Mnemonic.FMAXP,
                0b11110 => Arm64Mnemonic.FMINP,
                0b11111 when !sizeHi => Arm64Mnemonic.FDIV,
                0b11111 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: U=1 opcode 0b11111 with high size bit set"),
                _ => throw new("Impossible opcode")
            };
        else
            mnemonic = opcode switch
            {
                0b00000 => Arm64Mnemonic.SHADD,
                0b00001 => Arm64Mnemonic.SQADD,
                0b00010 => Arm64Mnemonic.SRHADD,
                0b00011 when size is 0b00 => Arm64Mnemonic.AND,
                0b00011 when size is 0b01 => Arm64Mnemonic.BIC,
                0b00011 when size is 0b10 => Arm64Mnemonic.ORR,
                0b00011 when size is 0b11 => Arm64Mnemonic.ORN,
                0b00100 => Arm64Mnemonic.SHSUB,
                0b00101 => Arm64Mnemonic.SQSUB,
                0b00110 => Arm64Mnemonic.CMGT,
                0b00111 => Arm64Mnemonic.CMGE,
                0b01000 => Arm64Mnemonic.SSHL,
                0b01001 => Arm64Mnemonic.SQSHL,
                0b01010 => Arm64Mnemonic.SRSHL,
                0b01011 => Arm64Mnemonic.SQRSHL,
                0b01100 => Arm64Mnemonic.SMAX,
                0b01101 => Arm64Mnemonic.SMIN,
                0b01110 => Arm64Mnemonic.SABD,
                0b01111 => Arm64Mnemonic.SABA,
                0b10000 => Arm64Mnemonic.ADD,
                0b10001 => Arm64Mnemonic.CMTST,
                0b10010 => Arm64Mnemonic.MLA,
                0b10011 => Arm64Mnemonic.MUL,
                0b10100 => Arm64Mnemonic.SMAXP,
                0b10101 => Arm64Mnemonic.SMINP,
                0b10110 => Arm64Mnemonic.SQDMULH,
                0b10111 => Arm64Mnemonic.ADDP,
                0b11000 when !sizeHi => Arm64Mnemonic.FMAXNM,
                0b11000 => Arm64Mnemonic.FMINNM,
                0b11001 when !sizeHi => Arm64Mnemonic.FMLA,
                0b11001 => Arm64Mnemonic.FMLS,
                0b11010 when !sizeHi => Arm64Mnemonic.FADD,
                0b11010 => Arm64Mnemonic.FSUB,
                0b11011 when !sizeHi => Arm64Mnemonic.FMULX,
                0b11011 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: opcode 0b11011 with high size bit set"),
                0b11100 when !sizeHi => Arm64Mnemonic.FCMEQ,
                0b11100 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: opcode 0b11100 with high size bit set"),
                0b11101 when size is 0b00 => Arm64Mnemonic.FMLAL, //TODO or FMLAL2
                0b11101 when size is 0b01 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: opcode 0b11101 with size 0b01"),
                0b11101 when size is 0b10 => Arm64Mnemonic.FMLSL, //TODO or FMLSL2
                0b11101 when size is 0b11 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: opcode 0b11101 with size 0b11"),
                0b11110 when !sizeHi => Arm64Mnemonic.FMAX,
                0b11110 => Arm64Mnemonic.FMIN,
                0b11111 when !sizeHi => Arm64Mnemonic.FRECPS,
                0b11111 => Arm64Mnemonic.FRSQRTS,
                _ => throw new("Impossible opcode")
            };

        var category = mnemonic switch
        {
            Arm64Mnemonic.CMGT or Arm64Mnemonic.CMGE or Arm64Mnemonic.CMTST or Arm64Mnemonic.CMHI or Arm64Mnemonic.CMHS or Arm64Mnemonic.CMEQ
                or Arm64Mnemonic.FCMEQ or Arm64Mnemonic.FCMGE or Arm64Mnemonic.FCMGT or Arm64Mnemonic.FACGE or Arm64Mnemonic.FACGT => Arm64MnemonicCategory.SimdComparison,
            _ => Arm64MnemonicCategory.SimdVectorMath,
        };

        //Three groups of arrangements based on how much of size is used
        //If the top bit is specified (i.e. sizeHi used) then arrangement is a 2-bit field - lower bit of size : Q
        //If both bits are specified, arrangement is a 1-bit field - Q
        //If neither bit is specified, arrangement is a 3-bit field - size : Q

        Arm64ArrangementSpecifier arrangement;
        Arm64Register baseReg;

        if (mnemonic is Arm64Mnemonic.AND or Arm64Mnemonic.BIC or Arm64Mnemonic.ORR or Arm64Mnemonic.ORN
            or Arm64Mnemonic.EOR or Arm64Mnemonic.BSL or Arm64Mnemonic.BIT or Arm64Mnemonic.BIF)
        {
            baseReg = Arm64Register.V0;
            arrangement = q ? Arm64ArrangementSpecifier.SixteenB : Arm64ArrangementSpecifier.EightB;
        }
        else if (opcode < 0b11000)
        {
            //"Simple" instructions
            baseReg = Arm64Register.V0;

            arrangement = size switch
            {
                0b00 when q => Arm64ArrangementSpecifier.SixteenB,
                0b00 => Arm64ArrangementSpecifier.EightB,
                0b01 when q => Arm64ArrangementSpecifier.EightH,
                0b01 => Arm64ArrangementSpecifier.FourH,
                0b10 when q => Arm64ArrangementSpecifier.FourS,
                0b10 => Arm64ArrangementSpecifier.TwoS,
                0b11 when q => Arm64ArrangementSpecifier.TwoD,
                0b11 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: 1d arrangement is reserved"),
                _ => throw new("Impossible size")
            };
        }
        else if (mnemonic is Arm64Mnemonic.FMLAL or Arm64Mnemonic.FMLSL)
        {
            throw new NotImplementedException();
        }
        else
        {
            //Uses the high bit of size, leaving only bit 22 as sz, and q
            var arrangementBits = (size & 0b1) << 1 | (uint)(q ? 1 : 0);

            arrangement = arrangementBits switch
            {
                0b00 => Arm64ArrangementSpecifier.TwoS,
                0b01 => Arm64ArrangementSpecifier.FourS,
                0b10 => throw new Arm64UndefinedInstructionException("Advanced SIMD three same: arrangement: sz = 1, Q = 0: reserved"),
                0b11 => Arm64ArrangementSpecifier.TwoD,
                _ => throw new("Impossible arrangement bits")
            };
            baseReg = Arm64Register.V0;
        }

        var regD = baseReg + rd;
        var regN = baseReg + rn;
        var regM = baseReg + rm;

        return new()
        {
            Mnemonic = mnemonic,
            Op0Kind = Arm64OperandKind.Register,
            Op1Kind = Arm64OperandKind.Register,
            Op2Kind = Arm64OperandKind.Register,
            Op0Arrangement = arrangement,
            Op1Arrangement = arrangement,
            Op2Arrangement = arrangement,
            Op0Reg = regD,
            Op1Reg = regN,
            Op2Reg = regM,
            MnemonicCategory = category,
        };
    }
}
