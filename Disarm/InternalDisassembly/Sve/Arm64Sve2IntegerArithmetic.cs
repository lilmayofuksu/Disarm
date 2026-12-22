namespace Disarm.InternalDisassembly;

//Top byte 0x45
internal static partial class Arm64Sve2Integer
{
    //Bits 13-10
    private static readonly Arm64Mnemonic[] LongAddSubtractMnemonics =
    {
        Arm64Mnemonic.SADDLB, Arm64Mnemonic.SADDLT, Arm64Mnemonic.UADDLB, Arm64Mnemonic.UADDLT,
        Arm64Mnemonic.SSUBLB, Arm64Mnemonic.SSUBLT, Arm64Mnemonic.USUBLB, Arm64Mnemonic.USUBLT,
        Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.SABDLB, Arm64Mnemonic.SABDLT, Arm64Mnemonic.UABDLB, Arm64Mnemonic.UABDLT,
    };

    //Bits 12-10
    private static readonly Arm64Mnemonic[] WideAddSubtractMnemonics =
    {
        Arm64Mnemonic.SADDWB, Arm64Mnemonic.SADDWT, Arm64Mnemonic.UADDWB, Arm64Mnemonic.UADDWT,
        Arm64Mnemonic.SSUBWB, Arm64Mnemonic.SSUBWT, Arm64Mnemonic.USUBWB, Arm64Mnemonic.USUBWT,
    };

    //Bits 12-10
    private static readonly Arm64Mnemonic[] LongMultiplyMnemonics =
    {
        Arm64Mnemonic.SQDMULLB, Arm64Mnemonic.SQDMULLT, Arm64Mnemonic.PMULLB, Arm64Mnemonic.PMULLT,
        Arm64Mnemonic.SMULLB, Arm64Mnemonic.SMULLT, Arm64Mnemonic.UMULLB, Arm64Mnemonic.UMULLT,
    };

    //Bits 13-10
    private static readonly Arm64Mnemonic[] NarrowingShiftMnemonics =
    {
        Arm64Mnemonic.SQSHRUNB, Arm64Mnemonic.SQSHRUNT, Arm64Mnemonic.SQRSHRUNB, Arm64Mnemonic.SQRSHRUNT,
        Arm64Mnemonic.SHRNB, Arm64Mnemonic.SHRNT, Arm64Mnemonic.RSHRNB, Arm64Mnemonic.RSHRNT,
        Arm64Mnemonic.SQSHRNB, Arm64Mnemonic.SQSHRNT, Arm64Mnemonic.SQRSHRNB, Arm64Mnemonic.SQRSHRNT,
        Arm64Mnemonic.UQSHRNB, Arm64Mnemonic.UQSHRNT, Arm64Mnemonic.UQRSHRNB, Arm64Mnemonic.UQRSHRNT,
    };

    //Bits 12-10
    private static readonly Arm64Mnemonic[] HighHalfAddSubtractMnemonics =
    {
        Arm64Mnemonic.ADDHNB, Arm64Mnemonic.ADDHNT, Arm64Mnemonic.RADDHNB, Arm64Mnemonic.RADDHNT,
        Arm64Mnemonic.SUBHNB, Arm64Mnemonic.SUBHNT, Arm64Mnemonic.RSUBHNB, Arm64Mnemonic.RSUBHNT,
    };

    private static Arm64Instruction DisassembleWideningPermuteShiftAndAccumulate(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(10, 6);

        switch (opcode)
        {
            case <= 0b001111:
                var mnemonic = LongAddSubtractMnemonics[opcode];
                return mnemonic == Arm64Mnemonic.INVALID ? Arm64Instruction.Undefined : CreateLong(instruction, mnemonic);
            case <= 0b010111 when size != 0:
                return CreateThreeVectors(instruction, WideAddSubtractMnemonics[opcode & 0b111], size, size, size - 1);
            case 0b011010 or 0b011011 when size is 0 or 2:
                //Polynomials of D elements are encoded as size 0, and there is no form for H elements
                return size == 0 ? CreateThreeVectors(instruction, LongMultiplyMnemonics[opcode & 0b111], 4, 3, 3) : Arm64Instruction.Undefined;
            case >= 0b011000 and <= 0b011111:
                return CreateLong(instruction, LongMultiplyMnemonics[opcode & 0b111]);
            case 0b100000:
                return CreateLong(instruction, Arm64Mnemonic.SADDLBT);
            case 0b100010:
                return CreateLong(instruction, Arm64Mnemonic.SSUBLBT);
            case 0b100011:
                return CreateLong(instruction, Arm64Mnemonic.SSUBLTB);
            case 0b100100:
                return CreateThreeVectors(instruction, Arm64Mnemonic.EORBT, size);
            case 0b100101:
                return CreateThreeVectors(instruction, Arm64Mnemonic.EORTB, size);
            case 0b100110:
                return size switch
                {
                    0 => CreateThreeVectors(instruction, Arm64Mnemonic.SMMLA, 2, 0, 0),
                    2 => CreateThreeVectors(instruction, Arm64Mnemonic.USMMLA, 2, 0, 0),
                    3 => CreateThreeVectors(instruction, Arm64Mnemonic.UMMLA, 2, 0, 0),
                    _ => Arm64Instruction.Undefined,
                };
            case 0b101000:
                return CreateLongShiftLeft(instruction, Arm64Mnemonic.SSHLLB);
            case 0b101001:
                return CreateLongShiftLeft(instruction, Arm64Mnemonic.SSHLLT);
            case 0b101010:
                return CreateLongShiftLeft(instruction, Arm64Mnemonic.USHLLB);
            case 0b101011:
                return CreateLongShiftLeft(instruction, Arm64Mnemonic.USHLLT);
            case 0b101100:
                return CreateThreeVectors(instruction, Arm64Mnemonic.BEXT, size);
            case 0b101101:
                return CreateThreeVectors(instruction, Arm64Mnemonic.BDEP, size);
            case 0b101110:
                return CreateThreeVectors(instruction, Arm64Mnemonic.BGRP, size);
            case 0b110000:
                return CreateLong(instruction, Arm64Mnemonic.SABALB);
            case 0b110001:
                return CreateLong(instruction, Arm64Mnemonic.SABALT);
            case 0b110010:
                return CreateLong(instruction, Arm64Mnemonic.UABALB);
            case 0b110011:
                return CreateLong(instruction, Arm64Mnemonic.UABALT);
            case 0b110100:
                return CreateThreeVectors(instruction, size < 2 ? Arm64Mnemonic.ADCLB : Arm64Mnemonic.SBCLB, 2 + (size & 1));
            case 0b110101:
                return CreateThreeVectors(instruction, size < 2 ? Arm64Mnemonic.ADCLT : Arm64Mnemonic.SBCLT, 2 + (size & 1));
            case 0b110110 or 0b110111 when instruction.GetBits(17, 4) == 0:
                return CreateDestructive(instruction, instruction.TestBit(16) ? Arm64Mnemonic.SQCADD : Arm64Mnemonic.CADD, size) with
                {
                    Op3 = Arm64Operand.FromImmediate(instruction.TestBit(10) ? 270 : 90),
                };
            case 0b111000:
                return CreateShift(instruction, Arm64Mnemonic.SSRA);
            case 0b111001:
                return CreateShift(instruction, Arm64Mnemonic.USRA);
            case 0b111010:
                return CreateShift(instruction, Arm64Mnemonic.SRSRA);
            case 0b111011:
                return CreateShift(instruction, Arm64Mnemonic.URSRA);
            case 0b111100:
                return CreateShift(instruction, Arm64Mnemonic.SRI);
            case 0b111101:
                return CreateShift(instruction, Arm64Mnemonic.SLI);
            case 0b111110:
                return CreateThreeVectors(instruction, Arm64Mnemonic.SABA, size);
            case 0b111111:
                return CreateThreeVectors(instruction, Arm64Mnemonic.UABA, size);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassembleNarrowingMatchHistogramAndCryptography(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(10, 6);

        switch (opcode)
        {
            case <= 0b001111:
                return size < 2 ? CreateNarrowingShift(instruction, NarrowingShiftMnemonics[opcode]) : DisassembleRegisterPairNarrowingShift(instruction);
            case <= 0b010101:
                return DisassembleSaturatingExtractNarrow(instruction);
            case >= 0b011000 and <= 0b011111 when size != 0:
                return CreateThreeVectors(instruction, HighHalfAddSubtractMnemonics[opcode & 0b111], size - 1, size, size);
            case >= 0b100000 and <= 0b100111 when size < 2:
                return Create(instruction.TestBit(4) ? Arm64Mnemonic.NMATCH : Arm64Mnemonic.MATCH) with
                {
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), Arm64SveUtils.ToArrangement(size)),
                    Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Zeroing),
                    Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(size)),
                    Op3 = Arm64Operand.FromRegister(instruction.GetZ(16), Arm64SveUtils.ToArrangement(size)),
                };
            case 0b101000 when size == 0:
                return CreateThreeVectors(instruction, Arm64Mnemonic.HISTSEG, 0);
            case >= 0b110000 and <= 0b110111 when size >= 2:
                return Create(Arm64Mnemonic.HISTCNT) with
                {
                    Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64SveUtils.ToArrangement(size)),
                    Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Zeroing),
                    Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(size)),
                    Op3 = Arm64Operand.FromRegister(instruction.GetZ(16), Arm64SveUtils.ToArrangement(size)),
                };
            case 0b111000 or 0b111001 when size == 0:
                return DisassembleDestructiveCryptography(instruction);
            case 0b111100 when size == 0:
                return CreateThreeVectors(instruction, Arm64Mnemonic.SM4EKEY, 2);
            case 0b111101 when size == 0:
                return CreateThreeVectors(instruction, Arm64Mnemonic.RAX1, 3);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassembleRegisterPairNarrowingShift(uint instruction)
    {
        //Only S to H is allocated
        if (instruction.GetBits(20, 4) != 0b1011 || instruction.TestBit(5))
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.GetBits(10, 4) switch
        {
            0b0010 => Arm64Mnemonic.SQRSHRUN,
            0b1010 => Arm64Mnemonic.SQRSHRN,
            0b1110 => Arm64Mnemonic.UQRSHRN,
            _ => Arm64Mnemonic.INVALID,
        };

        return mnemonic == Arm64Mnemonic.INVALID
            ? Arm64Instruction.Undefined
            : CreateRegisterPairNarrowing(instruction, mnemonic) with { Op2 = Arm64Operand.FromImmediate(16 - instruction.GetBits(16, 4)) };
    }

    private static Arm64Instruction DisassembleSaturatingExtractNarrow(uint instruction)
    {
        var opcode = instruction.GetBits(10, 3);

        //Like a shift by 0 of a register pair, with bit 16 set
        if (instruction.GetBits(16, 8) == 0b00110001)
        {
            if (instruction.TestBit(5))
                return Arm64Instruction.Undefined;

            return opcode switch
            {
                0b000 => CreateRegisterPairNarrowing(instruction, Arm64Mnemonic.SQCVTN),
                0b010 => CreateRegisterPairNarrowing(instruction, Arm64Mnemonic.UQCVTN),
                0b100 => CreateRegisterPairNarrowing(instruction, Arm64Mnemonic.SQCVTUN),
                _ => Arm64Instruction.Undefined,
            };
        }

        if (instruction.TestBit(23) || instruction.GetBits(16, 3) != 0)
            return Arm64Instruction.Undefined;

        uint size;
        switch (GetNarrowingTsz(instruction))
        {
            case 0b001: size = 0; break;
            case 0b010: size = 1; break;
            case 0b100: size = 2; break;
            default: return Arm64Instruction.Undefined;
        }

        var mnemonic = opcode switch
        {
            0b000 => Arm64Mnemonic.SQXTNB,
            0b001 => Arm64Mnemonic.SQXTNT,
            0b010 => Arm64Mnemonic.UQXTNB,
            0b011 => Arm64Mnemonic.UQXTNT,
            0b100 => Arm64Mnemonic.SQXTUNB,
            _ => Arm64Mnemonic.SQXTUNT,
        };

        return CreateTwoVectors(instruction, mnemonic, size, size + 1);
    }

    private static Arm64Instruction DisassembleDestructiveCryptography(uint instruction)
    {
        var isSecond = instruction.TestBit(10);

        switch (instruction.GetBits(16, 5))
        {
            case 0b00000 when instruction.GetBits(5, 5) == 0:
                var register = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64ArrangementSpecifier.B);
                return Create(isSecond ? Arm64Mnemonic.AESIMC : Arm64Mnemonic.AESMC) with { Op0 = register, Op1 = register };
            case 0b00010:
                return CreateDestructive(instruction, isSecond ? Arm64Mnemonic.AESD : Arm64Mnemonic.AESE, 0);
            case 0b00011 when !isSecond:
                return CreateDestructive(instruction, Arm64Mnemonic.SM4E, 2);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// Zd, Zn, Zm, where the sources are half as wide as the destination that the size field gives.
    /// </summary>
    private static Arm64Instruction CreateLong(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        return size == 0 ? Arm64Instruction.Undefined : CreateThreeVectors(instruction, mnemonic, size, size - 1, size - 1);
    }

    private static Arm64Instruction CreateShift(uint instruction, Arm64Mnemonic mnemonic)
    {
        var tsz = instruction.GetBits(22, 2) << 2 | instruction.GetBits(19, 2);
        if (!Arm64SveUtils.TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        var imm3 = instruction.GetBits(16, 3);
        return CreateTwoVectors(instruction, mnemonic, size, size) with
        {
            Op2 = mnemonic == Arm64Mnemonic.SLI ? Arm64SveUtils.GetLeftShiftAmount(tsz, imm3, size) : Arm64SveUtils.GetRightShiftAmount(tsz, imm3, size),
        };
    }

    private static Arm64Instruction CreateLongShiftLeft(uint instruction, Arm64Mnemonic mnemonic)
    {
        var tsz = GetNarrowingTsz(instruction);
        if (instruction.TestBit(23) || !Arm64SveUtils.TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        return CreateTwoVectors(instruction, mnemonic, size + 1, size) with { Op2 = Arm64SveUtils.GetLeftShiftAmount(tsz, instruction.GetBits(16, 3), size) };
    }

    private static Arm64Instruction CreateNarrowingShift(uint instruction, Arm64Mnemonic mnemonic)
    {
        var tsz = GetNarrowingTsz(instruction);
        if (!Arm64SveUtils.TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        return CreateTwoVectors(instruction, mnemonic, size, size + 1) with { Op2 = Arm64SveUtils.GetRightShiftAmount(tsz, instruction.GetBits(16, 3), size) };
    }

    private static Arm64Instruction CreateRegisterPairNarrowing(uint instruction, Arm64Mnemonic mnemonic) => Create(mnemonic) with
    {
        Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64ArrangementSpecifier.H),
        Op1 = Arm64Operand.FromRegisterList(instruction.GetZ(5), 2, Arm64ArrangementSpecifier.S),
    };

    //The size of the narrower elements, which can't be D
    private static uint GetNarrowingTsz(uint instruction) => instruction.GetBits(22, 1) << 2 | instruction.GetBits(19, 2);
}
