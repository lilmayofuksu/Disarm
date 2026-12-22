namespace Disarm.InternalDisassembly;

internal static class Arm64DataProcessingRegister
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op0 = instruction.TestBit(30);
        var op1 = instruction.TestBit(28);
        var op2 = instruction.GetBits(21, 4);
        var op3 = instruction.GetBits(10, 6);

        if (!op1)
        {
            if (!op2.TestBit(3))
                return LogicalShiftedRegister(instruction);

            return op2.TestBit(0)
                ? AddSubtractExtendedRegister(instruction)
                : AddSubtractShiftedRegister(instruction);
        }

        return op2 switch
        {
            0b0000 when op3 == 0 => AddSubtractWithCarry(instruction),
            0b0000 when (op3 & 0b01_1111) == 0b00_0001 => RotateRightIntoFlags(instruction),
            0b0000 when (op3 & 0b00_1111) == 0b00_0010 => EvaluateIntoFlags(instruction),
            0b0000 when (op3 & 0b11_1000) == 0b00_1000 => AddSubtractPointer(instruction),
            0b0010 => ConditionalCompare(instruction),
            0b0100 => ConditionalSelect(instruction),
            0b0110 when op0 => DataProcessing1Source(instruction),
            0b0110 => DataProcessing2Source(instruction),
            >= 0b1000 => DataProcessing3Source(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DataProcessing1Source(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var sFlag = instruction.TestBit(29);
        var opcode2 = instruction.GetBits(16, 5);
        var opcode = instruction.GetBits(10, 6);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (sFlag)
            return Arm64Instruction.Undefined;

        if (opcode2 == 1 && is64Bit)
            return opcode.TestBit(5) ? PointerAuthenticationWithSigningAddress(instruction) : PointerAuthentication1Source(instruction);

        if (opcode2 != 0)
            return Arm64Instruction.Undefined;

        var mnemonic = opcode switch
        {
            0b00_0000 => Arm64Mnemonic.RBIT,
            0b00_0001 => Arm64Mnemonic.REV16,
            0b00_0010 => is64Bit ? Arm64Mnemonic.REV32 : Arm64Mnemonic.REV,
            0b00_0011 when is64Bit => Arm64Mnemonic.REV,
            0b00_0100 => Arm64Mnemonic.CLZ,
            0b00_0101 => Arm64Mnemonic.CLS,
            0b00_0110 => Arm64Mnemonic.CTZ,
            0b00_0111 => Arm64Mnemonic.CNT,
            0b00_1000 => Arm64Mnemonic.ABS,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.GeneralDataProcessing,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
        };
    }

    private static Arm64Instruction PointerAuthentication1Source(uint instruction)
    {
        var opcode = instruction.GetBits(10, 6);
        var rn = instruction.GetBits(5, 5);

        var mnemonic = opcode switch
        {
            0b00_0000 => Arm64Mnemonic.PACIA,
            0b00_0001 => Arm64Mnemonic.PACIB,
            0b00_0010 => Arm64Mnemonic.PACDA,
            0b00_0011 => Arm64Mnemonic.PACDB,
            0b00_0100 => Arm64Mnemonic.AUTIA,
            0b00_0101 => Arm64Mnemonic.AUTIB,
            0b00_0110 => Arm64Mnemonic.AUTDA,
            0b00_0111 => Arm64Mnemonic.AUTDB,
            0b00_1000 => Arm64Mnemonic.PACIZA,
            0b00_1001 => Arm64Mnemonic.PACIZB,
            0b00_1010 => Arm64Mnemonic.PACDZA,
            0b00_1011 => Arm64Mnemonic.PACDZB,
            0b00_1100 => Arm64Mnemonic.AUTIZA,
            0b00_1101 => Arm64Mnemonic.AUTIZB,
            0b00_1110 => Arm64Mnemonic.AUTDZA,
            0b00_1111 => Arm64Mnemonic.AUTDZB,
            0b01_0000 => Arm64Mnemonic.XPACI,
            0b01_0001 => Arm64Mnemonic.XPACD,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //The first 8 take a modifier, the others only have the pointer and need Rn to be all ones
        var hasModifier = opcode < 0b00_1000;
        if (!hasModifier && rn != 31)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.PointerAuthentication,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
            Op1 = hasModifier ? Arm64Operand.FromRegister(instruction.GetXOrSp(5)) : default,
        };
    }

    //The instructions that sign or authenticate with the address of the signing instruction as a second modifier (FEAT_PAuth_LR)
    private static Arm64Instruction PointerAuthenticationWithSigningAddress(uint instruction)
    {
        var rn = instruction.GetBits(5, 5);
        var rd = instruction.GetBits(0, 5);

        var mnemonic = instruction.GetBits(10, 6) switch
        {
            0b10_0000 => Arm64Mnemonic.PACNBIASPPC,
            0b10_0001 => Arm64Mnemonic.PACNBIBSPPC,
            0b10_0010 => Arm64Mnemonic.PACIA171615,
            0b10_0011 => Arm64Mnemonic.PACIB171615,
            0b10_0100 => Arm64Mnemonic.AUTIASPPCR,
            0b10_0101 => Arm64Mnemonic.AUTIBSPPCR,
            0b10_1000 => Arm64Mnemonic.PACIASPPC,
            0b10_1001 => Arm64Mnemonic.PACIBSPPC,
            0b10_1110 => Arm64Mnemonic.AUTIA171615,
            0b10_1111 => Arm64Mnemonic.AUTIB171615,
            _ => Arm64Mnemonic.INVALID,
        };

        //Only these two have the address in any register. The others work on fixed registers, or use their own address.
        var hasAddressRegister = mnemonic is Arm64Mnemonic.AUTIASPPCR or Arm64Mnemonic.AUTIBSPPCR;
        if (mnemonic == Arm64Mnemonic.INVALID || rd != 0b11110 || !hasAddressRegister && rn != 0b11111)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.PointerAuthentication,
            Op0 = hasAddressRegister ? Arm64Operand.FromRegister(instruction.GetX(5)) : default,
        };
    }

    private static Arm64Instruction DataProcessing2Source(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var sFlag = instruction.TestBit(29);
        var opcode = instruction.GetBits(10, 6);
        var rm = (int)instruction.GetBits(16, 5);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (sFlag && (!is64Bit || opcode != 0))
            return Arm64Instruction.Undefined;

        //The tag and pointer authentication instructions only have a 64-bit form, and use the stack pointer in different places
        if (is64Bit)
        {
            switch (opcode)
            {
                case 0b00_0000:
                    return CreateTagOrPointerInstruction(sFlag ? Arm64Mnemonic.SUBPS : Arm64Mnemonic.SUBP, Arm64MnemonicCategory.MemoryTagging,
                        instruction.GetX(0), instruction.GetXOrSp(5), instruction.GetXOrSp(16));
                case 0b00_0100:
                    return CreateTagOrPointerInstruction(Arm64Mnemonic.IRG, Arm64MnemonicCategory.MemoryTagging,
                        instruction.GetXOrSp(0), instruction.GetXOrSp(5), instruction.GetX(16));
                case 0b00_0101:
                    return CreateTagOrPointerInstruction(Arm64Mnemonic.GMI, Arm64MnemonicCategory.MemoryTagging,
                        instruction.GetX(0), instruction.GetXOrSp(5), instruction.GetX(16));
                case 0b00_1100:
                    return CreateTagOrPointerInstruction(Arm64Mnemonic.PACGA, Arm64MnemonicCategory.PointerAuthentication,
                        instruction.GetX(0), instruction.GetX(5), instruction.GetXOrSp(16));
            }
        }

        var mnemonic = opcode switch
        {
            0b00_0010 => Arm64Mnemonic.UDIV,
            0b00_0011 => Arm64Mnemonic.SDIV,
            0b00_1000 => Arm64Mnemonic.LSLV,
            0b00_1001 => Arm64Mnemonic.LSRV,
            0b00_1010 => Arm64Mnemonic.ASRV,
            0b00_1011 => Arm64Mnemonic.RORV,
            0b01_0000 when !is64Bit => Arm64Mnemonic.CRC32B,
            0b01_0001 when !is64Bit => Arm64Mnemonic.CRC32H,
            0b01_0010 when !is64Bit => Arm64Mnemonic.CRC32W,
            0b01_0011 when is64Bit => Arm64Mnemonic.CRC32X,
            0b01_0100 when !is64Bit => Arm64Mnemonic.CRC32CB,
            0b01_0101 when !is64Bit => Arm64Mnemonic.CRC32CH,
            0b01_0110 when !is64Bit => Arm64Mnemonic.CRC32CW,
            0b01_0111 when is64Bit => Arm64Mnemonic.CRC32CX,
            0b01_1000 => Arm64Mnemonic.SMAX,
            0b01_1001 => Arm64Mnemonic.UMAX,
            0b01_1010 => Arm64Mnemonic.SMIN,
            0b01_1011 => Arm64Mnemonic.UMIN,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //The checksum itself is always 32 bits wide, only the data that's added to it can be 64
        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;
        var checksumBaseReg = mnemonic is Arm64Mnemonic.CRC32X or Arm64Mnemonic.CRC32CX ? Arm64Register.W0 : baseReg;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(checksumBaseReg + rd),
            Op1 = Arm64Operand.FromRegister(checksumBaseReg + rn),
            Op2 = Arm64Operand.FromRegister(baseReg + rm),
        };
    }

    private static Arm64Instruction CreateTagOrPointerInstruction(Arm64Mnemonic mnemonic, Arm64MnemonicCategory category, Arm64Register regD, Arm64Register regN, Arm64Register regM) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = category,
        Op0 = Arm64Operand.FromRegister(regD),
        Op1 = Arm64Operand.FromRegister(regN),
        Op2 = Arm64Operand.FromRegister(regM),
    };

    private static Arm64Instruction LogicalShiftedRegister(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opc = instruction.GetBits(29, 2);
        var isNegated = instruction.TestBit(21);
        var rm = (int)instruction.GetBits(16, 5);
        var imm6 = instruction.GetBits(10, 6);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (!is64Bit && imm6 > 31)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = opc switch
            {
                0b00 => isNegated ? Arm64Mnemonic.BIC : Arm64Mnemonic.AND,
                0b01 => isNegated ? Arm64Mnemonic.ORN : Arm64Mnemonic.ORR,
                0b10 => isNegated ? Arm64Mnemonic.EON : Arm64Mnemonic.EOR,
                _ => isNegated ? Arm64Mnemonic.BICS : Arm64Mnemonic.ANDS,
            },
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = CreateShiftedRegister(baseReg + rm, instruction),
        };
    }

    private static Arm64Instruction AddSubtractShiftedRegister(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var setsFlags = instruction.TestBit(29);
        var shift = instruction.GetBits(22, 2);
        var rm = (int)instruction.GetBits(16, 5);
        var imm6 = instruction.GetBits(10, 6);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        //Unlike the logical instructions these can't rotate
        if (shift == 0b11 || !is64Bit && imm6 > 31)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = Arm64DataProcessingImmediate.GetAddSubtractMnemonic(isSubtract, setsFlags),
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = CreateShiftedRegister(baseReg + rm, instruction),
        };
    }

    private static Arm64Operand CreateShiftedRegister(Arm64Register register, uint instruction)
    {
        var shiftType = (Arm64ShiftType)instruction.GetBits(22, 2);
        var amount = (int)instruction.GetBits(10, 6);

        //LSL #0 is how the plain register is encoded. The other shifts by 0 are encodings of their own.
        return shiftType == Arm64ShiftType.LSL && amount == 0
            ? Arm64Operand.FromRegister(register)
            : Arm64Operand.FromShiftedRegister(register, shiftType, amount);
    }

    private static Arm64Instruction AddSubtractExtendedRegister(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var setsFlags = instruction.TestBit(29);
        var opt = instruction.GetBits(22, 2);
        var rm = (int)instruction.GetBits(16, 5);
        var extendType = (Arm64ExtendType)instruction.GetBits(13, 3);
        var shiftAmount = (int)instruction.GetBits(10, 3);
        var rn = instruction.GetBits(5, 5);
        var rd = instruction.GetBits(0, 5);

        if (opt != 0 || shiftAmount > 4)
            return Arm64Instruction.Undefined;

        //As with an immediate, only the forms that set the flags have the zero register as their destination
        var regD = setsFlags
            ? (is64Bit ? Arm64Register.X0 : Arm64Register.W0) + (int)rd
            : DisassembleExtensions.ToRegisterOrSp(rd, is64Bit);
        var regN = DisassembleExtensions.ToRegisterOrSp(rn, is64Bit);
        var regM = (is64Bit && extendType is Arm64ExtendType.UXTX or Arm64ExtendType.SXTX ? Arm64Register.X0 : Arm64Register.W0) + rm;

        return new()
        {
            Mnemonic = Arm64DataProcessingImmediate.GetAddSubtractMnemonic(isSubtract, setsFlags),
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(regD),
            Op1 = Arm64Operand.FromRegister(regN),
            Op2 = CreateExtendedRegister(regM, extendType, shiftAmount, is64Bit, regD.IsSp() || regN.IsSp()),
        };
    }

    private static Arm64Operand CreateExtendedRegister(Arm64Register register, Arm64ExtendType extendType, int amount, bool is64Bit, bool usesStackPointer)
    {
        //Extending a register to the size it already has does nothing. Next to the stack pointer, which the shifted register
        //form can't have, that's how a plain or left shifted register is encoded.
        var isPlainRegister = usesStackPointer && extendType == (is64Bit ? Arm64ExtendType.UXTX : Arm64ExtendType.UXTW);
        if (!isPlainRegister)
            return Arm64Operand.FromExtendedRegister(register, extendType, amount);

        return amount == 0
            ? Arm64Operand.FromRegister(register)
            : Arm64Operand.FromShiftedRegister(register, Arm64ShiftType.LSL, amount);
    }

    private static Arm64Instruction AddSubtractWithCarry(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var setsFlags = instruction.TestBit(29);
        var rm = (int)instruction.GetBits(16, 5);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = isSubtract
                ? setsFlags ? Arm64Mnemonic.SBCS : Arm64Mnemonic.SBC
                : setsFlags ? Arm64Mnemonic.ADCS : Arm64Mnemonic.ADC,
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromRegister(baseReg + rm),
        };
    }

    //ADDPT and SUBPT (FEAT_CPA)
    private static Arm64Instruction AddSubtractPointer(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var sFlag = instruction.TestBit(29);
        var shiftAmount = (int)instruction.GetBits(10, 3);

        if (!is64Bit || sFlag)
            return Arm64Instruction.Undefined;

        var offset = instruction.GetX(16);

        return new()
        {
            Mnemonic = isSubtract ? Arm64Mnemonic.SUBPT : Arm64Mnemonic.ADDPT,
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(instruction.GetXOrSp(0)),
            Op1 = Arm64Operand.FromRegister(instruction.GetXOrSp(5)),
            Op2 = shiftAmount == 0
                ? Arm64Operand.FromRegister(offset)
                : Arm64Operand.FromShiftedRegister(offset, Arm64ShiftType.LSL, shiftAmount),
        };
    }

    private static Arm64Instruction RotateRightIntoFlags(uint instruction)
    {
        var sfOpS = instruction.GetBits(29, 3);
        var imm6 = instruction.GetBits(15, 6);
        var o2 = instruction.TestBit(4);
        var mask = instruction.GetBits(0, 4);

        if (sfOpS != 0b101 || o2)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.RMIF,
            MnemonicCategory = Arm64MnemonicCategory.FlagMath,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(5)),
            Op1 = Arm64Operand.FromImmediate(imm6),
            Op2 = Arm64Operand.FromImmediate(mask),
        };
    }

    private static Arm64Instruction EvaluateIntoFlags(uint instruction)
    {
        var sfOpS = instruction.GetBits(29, 3);
        var opcode2 = instruction.GetBits(15, 6);
        var isHalfword = instruction.TestBit(14);
        var o3AndMask = instruction.GetBits(0, 5);

        if (sfOpS != 0b001 || opcode2 != 0 || o3AndMask != 0b0_1101)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = isHalfword ? Arm64Mnemonic.SETF16 : Arm64Mnemonic.SETF8,
            MnemonicCategory = Arm64MnemonicCategory.FlagMath,
            Op0 = Arm64Operand.FromRegister(instruction.GetW(5)),
        };
    }

    private static Arm64Instruction ConditionalCompare(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var sFlag = instruction.TestBit(29);
        var rmOrImm5 = instruction.GetBits(16, 5);
        var condition = (Arm64ConditionCode)instruction.GetBits(12, 4);
        var isImmediate = instruction.TestBit(11);
        var o2 = instruction.TestBit(10);
        var rn = (int)instruction.GetBits(5, 5);
        var o3 = instruction.TestBit(4);
        var nzcv = instruction.GetBits(0, 4);

        if (!sFlag || o2 || o3)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = isSubtract ? Arm64Mnemonic.CCMP : Arm64Mnemonic.CCMN,
            MnemonicCategory = Arm64MnemonicCategory.Comparison,
            Op0 = Arm64Operand.FromRegister(baseReg + rn),
            Op1 = isImmediate
                ? Arm64Operand.FromImmediate(rmOrImm5)
                : Arm64Operand.FromRegister(baseReg + (int)rmOrImm5),
            Op2 = Arm64Operand.FromImmediate(nzcv),
            FinalOpConditionCode = condition,
        };
    }

    private static Arm64Instruction ConditionalSelect(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isInverted = instruction.TestBit(30);
        var sFlag = instruction.TestBit(29);
        var rm = (int)instruction.GetBits(16, 5);
        var condition = (Arm64ConditionCode)instruction.GetBits(12, 4);
        var op2 = instruction.GetBits(10, 2);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (sFlag || op2 > 1)
            return Arm64Instruction.Undefined;

        var isIncremented = op2 == 1;
        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = isInverted
                ? isIncremented ? Arm64Mnemonic.CSNEG : Arm64Mnemonic.CSINV
                : isIncremented ? Arm64Mnemonic.CSINC : Arm64Mnemonic.CSEL,
            MnemonicCategory = Arm64MnemonicCategory.Comparison,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromRegister(baseReg + rm),
            FinalOpConditionCode = condition,
        };
    }

    private static Arm64Instruction DataProcessing3Source(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var op54 = instruction.GetBits(29, 2);
        var op31 = instruction.GetBits(21, 3);
        var rm = (int)instruction.GetBits(16, 5);
        var o0 = instruction.TestBit(15);
        var ra = (int)instruction.GetBits(10, 5);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        //Only the plain multiply-accumulates have a 32-bit form
        if (op54 != 0 || !is64Bit && op31 != 0)
            return Arm64Instruction.Undefined;

        var mnemonic = op31 switch
        {
            0b000 => o0 ? Arm64Mnemonic.MSUB : Arm64Mnemonic.MADD,
            0b001 => o0 ? Arm64Mnemonic.SMSUBL : Arm64Mnemonic.SMADDL,
            0b010 when !o0 => Arm64Mnemonic.SMULH,
            0b011 => o0 ? Arm64Mnemonic.MSUBPT : Arm64Mnemonic.MADDPT,
            0b101 => o0 ? Arm64Mnemonic.UMSUBL : Arm64Mnemonic.UMADDL,
            0b110 when !o0 => Arm64Mnemonic.UMULH,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        //The widening multiplies read 32-bit sources but write a 64-bit result
        var sourceBaseReg = op31 is 0b001 or 0b101 ? Arm64Register.W0 : baseReg;
        var hasAccumulator = mnemonic is not (Arm64Mnemonic.SMULH or Arm64Mnemonic.UMULH);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(sourceBaseReg + rn),
            Op2 = Arm64Operand.FromRegister(sourceBaseReg + rm),
            Op3 = hasAccumulator ? Arm64Operand.FromRegister(baseReg + ra) : default,
        };
    }
}
