namespace Disarm.InternalDisassembly;

internal static class Arm64DataProcessingAliases
{
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.ADD:
                RemapAddToMove(ref instruction);
                break;
            case Arm64Mnemonic.ADDS when instruction.Op0Reg.IsZr():
                RemapToComparison(ref instruction, Arm64Mnemonic.CMN);
                break;
            case Arm64Mnemonic.SUBS when instruction.Op0Reg.IsZr():
                RemapToComparison(ref instruction, Arm64Mnemonic.CMP);
                break;
            case Arm64Mnemonic.ANDS when instruction.Op0Reg.IsZr():
                RemapToComparison(ref instruction, Arm64Mnemonic.TST);
                break;
            case Arm64Mnemonic.SUB when instruction.Op1Reg.IsZr():
                RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.NEG);
                break;
            case Arm64Mnemonic.SUBS when instruction.Op1Reg.IsZr():
                RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.NEGS);
                break;
            case Arm64Mnemonic.SBC when instruction.Op1Reg.IsZr():
                RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.NGC);
                break;
            case Arm64Mnemonic.SBCS when instruction.Op1Reg.IsZr():
                RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.NGCS);
                break;
            case Arm64Mnemonic.ORN when instruction.Op1Reg.IsZr():
                RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.MVN);
                break;
            case Arm64Mnemonic.ORR when instruction.Op1Reg.IsZr():
                RemapOrToMove(ref instruction);
                break;
            case Arm64Mnemonic.MOVZ or Arm64Mnemonic.MOVN:
                RemapWideMove(ref instruction);
                break;
            case Arm64Mnemonic.MADD or Arm64Mnemonic.MSUB or Arm64Mnemonic.SMADDL or Arm64Mnemonic.SMSUBL or Arm64Mnemonic.UMADDL or Arm64Mnemonic.UMSUBL when instruction.Op3Reg.IsZr():
                RemapMultiplyAccumulate(ref instruction);
                break;
            case Arm64Mnemonic.CSINC or Arm64Mnemonic.CSINV or Arm64Mnemonic.CSNEG:
                RemapConditionalSelect(ref instruction);
                break;
            case Arm64Mnemonic.LSLV:
                instruction.Mnemonic = Arm64Mnemonic.LSL;
                break;
            case Arm64Mnemonic.LSRV:
                instruction.Mnemonic = Arm64Mnemonic.LSR;
                break;
            case Arm64Mnemonic.ASRV:
                instruction.Mnemonic = Arm64Mnemonic.ASR;
                break;
            case Arm64Mnemonic.RORV:
                instruction.Mnemonic = Arm64Mnemonic.ROR;
                break;
            case Arm64Mnemonic.EXTR when instruction.Op1Reg == instruction.Op2Reg:
                //EXTR Rd, Rn, Rn, #imm => ROR Rd, Rn, #imm
                instruction.Mnemonic = Arm64Mnemonic.ROR;
                instruction.MnemonicCategory = Arm64MnemonicCategory.Math;
                instruction.Op2 = instruction.Op3;
                instruction.Op3 = default;
                break;
            case Arm64Mnemonic.SUBPS when instruction.Op0Reg.IsZr():
                RemapToComparison(ref instruction, Arm64Mnemonic.CMPP);
                break;
            case Arm64Mnemonic.IRG when instruction.Op2Reg.IsZr():
                //Not excluding any tags is the default
                instruction.Op2 = default;
                break;
            case Arm64Mnemonic.SBFM or Arm64Mnemonic.UBFM:
                RemapBitfieldMove(ref instruction);
                break;
            case Arm64Mnemonic.BFM:
                RemapBitfieldInsert(ref instruction);
                break;
        }
    }

    private static void RemapAddToMove(ref Arm64Instruction instruction)
    {
        //ORR can't have the stack pointer as an operand, so moves to and from it add 0 instead
        if (!instruction.Op0Reg.IsSp() && !instruction.Op1Reg.IsSp())
            return;

        //A 0 that's shifted left isn't written as a move
        if (instruction.Op2Kind != Arm64OperandKind.Immediate || instruction.Op2Imm != 0 || instruction.Op2ShiftType != Arm64ShiftType.NONE)
            return;

        instruction.Mnemonic = Arm64Mnemonic.MOV;
        instruction.MnemonicCategory = Arm64MnemonicCategory.Move;
        instruction.Op2 = default;
    }

    private static void RemapToComparison(ref Arm64Instruction instruction, Arm64Mnemonic mnemonic)
    {
        //The result is discarded, only the flags matter
        instruction.Mnemonic = mnemonic;
        instruction.MnemonicCategory = Arm64MnemonicCategory.Comparison;
        instruction.Op0 = instruction.Op1;
        instruction.Op1 = instruction.Op2;
        instruction.Op2 = default;
    }

    private static void RemapWithoutFirstSource(ref Arm64Instruction instruction, Arm64Mnemonic mnemonic)
    {
        instruction.Mnemonic = mnemonic;
        instruction.Op1 = instruction.Op2;
        instruction.Op2 = default;
    }

    private static void RemapOrToMove(ref Arm64Instruction instruction)
    {
        if (instruction.Op2Kind == Arm64OperandKind.Register)
        {
            //A shifted register is more than a move
            if (instruction.Op2ShiftType != Arm64ShiftType.NONE)
                return;
        }
        else
        {
            //MOVZ and MOVN are preferred for the values they can encode
            var is64Bit = instruction.Op1Reg == Arm64Register.XZR;
            if (IsWideMoveImmediate((ulong)instruction.Op2Imm, is64Bit))
                return;

            instruction.Op2Imm = SignExtendToRegister(instruction.Op2Imm, is64Bit);
        }

        RemapWithoutFirstSource(ref instruction, Arm64Mnemonic.MOV);
        instruction.MnemonicCategory = Arm64MnemonicCategory.Move;
    }

    private static void RemapWideMove(ref Arm64Instruction instruction)
    {
        var is64Bit = instruction.Op0Reg is >= Arm64Register.X0 and <= Arm64Register.XZR;

        //A shifted 0 is the same value as one that isn't, which is the preferred encoding
        if (instruction.Op1Imm == 0 && instruction.Op1ShiftAmount != 0)
            return;

        var value = instruction.Op1Imm << instruction.Op1ShiftAmount;
        if (instruction.Mnemonic == Arm64Mnemonic.MOVN)
        {
            value = ~value;

            //Inverting a halfword of ones leaves the other halfword of a 32-bit register, which is what MOVZ is for
            if (!is64Bit && instruction.Op1Imm == 0xFFFF)
                return;
        }

        instruction.Mnemonic = Arm64Mnemonic.MOV;
        instruction.Op1 = Arm64Operand.FromImmediate(SignExtendToRegister(value, is64Bit));
    }

    private static long SignExtendToRegister(long value, bool is64Bit) => is64Bit ? value : (int)value;

    /// <summary>
    /// Whether a single MOVZ or MOVN could produce the value, because it or its inverse only has bits in one aligned halfword.
    /// </summary>
    private static bool IsWideMoveImmediate(ulong value, bool is64Bit)
    {
        var inverse = is64Bit ? ~value : ~value & uint.MaxValue;

        for (var shift = 0; shift < (is64Bit ? 64 : 32); shift += 16)
        {
            var otherHalfwords = ~(0xFFFFUL << shift);
            if ((value & otherHalfwords) == 0 || (inverse & otherHalfwords) == 0)
                return true;
        }

        return false;
    }

    private static void RemapMultiplyAccumulate(ref Arm64Instruction instruction)
    {
        //Accumulating onto the zero register is a plain multiplication, or a negated one
        instruction.Mnemonic = instruction.Mnemonic switch
        {
            Arm64Mnemonic.MADD => Arm64Mnemonic.MUL,
            Arm64Mnemonic.MSUB => Arm64Mnemonic.MNEG,
            Arm64Mnemonic.SMADDL => Arm64Mnemonic.SMULL,
            Arm64Mnemonic.SMSUBL => Arm64Mnemonic.SMNEGL,
            Arm64Mnemonic.UMADDL => Arm64Mnemonic.UMULL,
            _ => Arm64Mnemonic.UMNEGL,
        };
        instruction.Op3 = default;
    }

    private static void RemapConditionalSelect(ref Arm64Instruction instruction)
    {
        //AL and NV can't be inverted
        if (instruction.Op1Reg != instruction.Op2Reg || instruction.FinalOpConditionCode is Arm64ConditionCode.AL or Arm64ConditionCode.NV)
            return;

        var isZero = instruction.Op1Reg.IsZr();
        instruction.FinalOpConditionCode = instruction.FinalOpConditionCode.Invert();
        instruction.Op2 = default;

        if (isZero && instruction.Mnemonic != Arm64Mnemonic.CSNEG)
        {
            //CSINC Rd, ZR, ZR, cond => CSET Rd, !cond, and CSINV => CSETM
            instruction.Mnemonic = instruction.Mnemonic == Arm64Mnemonic.CSINC ? Arm64Mnemonic.CSET : Arm64Mnemonic.CSETM;
            instruction.Op1 = default;
            return;
        }

        //CSINC Rd, Rn, Rn, cond => CINC Rd, Rn, !cond, and the same for the others
        instruction.Mnemonic = instruction.Mnemonic switch
        {
            Arm64Mnemonic.CSINC => Arm64Mnemonic.CINC,
            Arm64Mnemonic.CSINV => Arm64Mnemonic.CINV,
            _ => Arm64Mnemonic.CNEG,
        };
    }

    private static void RemapBitfieldMove(ref Arm64Instruction instruction)
    {
        var isSigned = instruction.Mnemonic == Arm64Mnemonic.SBFM;
        var is64Bit = instruction.Op0Reg is >= Arm64Register.X0 and <= Arm64Register.XZR;
        var registerSize = is64Bit ? 64 : 32;
        var immr = instruction.Op2Imm;
        var imms = instruction.Op3Imm;

        if (imms == registerSize - 1)
        {
            //[SU]BFM Rd, Rn, #shift, #(size-1) => ASR/LSR Rd, Rn, #shift
            instruction.Mnemonic = isSigned ? Arm64Mnemonic.ASR : Arm64Mnemonic.LSR;
            instruction.MnemonicCategory = Arm64MnemonicCategory.Math;
            instruction.Op3 = default;
            return;
        }

        if (!isSigned && imms + 1 == immr)
        {
            //UBFM Rd, Rn, #(size-shift), #(size-1-shift) => LSL Rd, Rn, #shift
            instruction.Mnemonic = Arm64Mnemonic.LSL;
            instruction.MnemonicCategory = Arm64MnemonicCategory.Math;
            instruction.Op2Imm = registerSize - immr;
            instruction.Op3 = default;
            return;
        }

        //Zero extension always clears the top half of the X register, so UXTB and UXTH only have a W form and UXTW doesn't exist
        if (immr == 0 && (isSigned || !is64Bit) && imms is 7 or 15 or 31)
        {
            //[SU]BFM Rd, Rn, #0, #(7|15|31) => [SU]XT[BHW] Rd, Wn
            instruction.Mnemonic = imms switch
            {
                7 => isSigned ? Arm64Mnemonic.SXTB : Arm64Mnemonic.UXTB,
                15 => isSigned ? Arm64Mnemonic.SXTH : Arm64Mnemonic.UXTH,
                _ => Arm64Mnemonic.SXTW,
            };
            if (is64Bit)
                instruction.Op1Reg = Arm64Register.W0 + (instruction.Op1Reg - Arm64Register.X0);
            instruction.Op2 = default;
            instruction.Op3 = default;
            return;
        }

        if (imms < immr)
        {
            //[SU]BFM Rd, Rn, #(size-lsb), #(width-1) => [SU]BFIZ Rd, Rn, #lsb, #width
            instruction.Mnemonic = isSigned ? Arm64Mnemonic.SBFIZ : Arm64Mnemonic.UBFIZ;
            instruction.Op2Imm = registerSize - immr;
            instruction.Op3Imm = imms + 1;
            return;
        }

        //[SU]BFM Rd, Rn, #lsb, #(lsb+width-1) => [SU]BFX Rd, Rn, #lsb, #width
        instruction.Mnemonic = isSigned ? Arm64Mnemonic.SBFX : Arm64Mnemonic.UBFX;
        instruction.Op3Imm = imms - immr + 1;
    }

    private static void RemapBitfieldInsert(ref Arm64Instruction instruction)
    {
        var registerSize = instruction.Op0Reg is >= Arm64Register.X0 and <= Arm64Register.XZR ? 64 : 32;
        var immr = instruction.Op2Imm;
        var imms = instruction.Op3Imm;

        if (imms < immr)
        {
            //BFM Rd, Rn, #(size-lsb), #(width-1) => BFI Rd, Rn, #lsb, #width
            instruction.Mnemonic = Arm64Mnemonic.BFI;
            instruction.Op2Imm = registerSize - immr;
            instruction.Op3Imm = imms + 1;

            if (instruction.Op1Reg.IsZr())
            {
                //Inserting zeroes clears the field: BFI Rd, ZR, #lsb, #width => BFC Rd, #lsb, #width
                instruction.Mnemonic = Arm64Mnemonic.BFC;
                instruction.Op1 = instruction.Op2;
                instruction.Op2 = instruction.Op3;
                instruction.Op3 = default;
            }

            return;
        }

        //BFM Rd, Rn, #lsb, #(lsb+width-1) => BFXIL Rd, Rn, #lsb, #width
        instruction.Mnemonic = Arm64Mnemonic.BFXIL;
        instruction.Op3Imm = imms - immr + 1;
    }
}
