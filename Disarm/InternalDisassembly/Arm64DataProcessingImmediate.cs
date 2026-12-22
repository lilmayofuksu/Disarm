namespace Disarm.InternalDisassembly;

internal static class Arm64DataProcessingImmediate
{
    public static Arm64Instruction Disassemble(uint instruction) => instruction.GetBits(23, 3) switch
    {
        0b000 or 0b001 => PcRelativeAddressing(instruction),
        0b010 => AddSubtractImmediate(instruction),
        0b011 when instruction.TestBit(22) => MinMaxImmediate(instruction),
        0b011 => AddSubtractImmediateWithTags(instruction),
        0b100 => LogicalImmediate(instruction),
        0b101 => MoveWideImmediate(instruction),
        0b110 => Bitfield(instruction),
        _ when instruction.GetBits(29, 2) == 0b11 => AuthenticateWithSigningAddress(instruction),
        _ => Extract(instruction),
    };

    private static Arm64Instruction PcRelativeAddressing(uint instruction)
    {
        var isPage = instruction.TestBit(31);
        var immlo = instruction.GetBits(29, 2);
        var immhi = instruction.GetSignedBits(5, 19);

        //Signed 21-bit immediate, which gives a range of +/- 1MB
        //ADRP counts in pages of 4KB, for a range of +/- 4GB
        var offset = (long)immhi << 2 | immlo;
        if (isPage)
            offset <<= 12;

        return new()
        {
            Mnemonic = isPage ? Arm64Mnemonic.ADRP : Arm64Mnemonic.ADR,
            MnemonicCategory = Arm64MnemonicCategory.LoadAddress,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
            Op1Kind = isPage ? Arm64OperandKind.ImmediatePageRelative : Arm64OperandKind.ImmediatePcRelative,
            Op1Imm = offset,
        };
    }

    private static Arm64Instruction AddSubtractImmediate(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var setsFlags = instruction.TestBit(29);
        var isShiftedLeftBy12 = instruction.TestBit(22);
        var imm12 = instruction.GetBits(10, 12);
        var rn = instruction.GetBits(5, 5);
        var rd = instruction.GetBits(0, 5);

        //The forms that set the flags can discard the result, so their destination is the zero register instead of the stack pointer
        var regD = setsFlags
            ? (is64Bit ? Arm64Register.X0 : Arm64Register.W0) + (int)rd
            : DisassembleExtensions.ToRegisterOrSp(rd, is64Bit);

        return new()
        {
            Mnemonic = GetAddSubtractMnemonic(isSubtract, setsFlags),
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(regD),
            Op1 = Arm64Operand.FromRegister(DisassembleExtensions.ToRegisterOrSp(rn, is64Bit)),
            Op2 = isShiftedLeftBy12
                ? Arm64Operand.FromShiftedImmediate(imm12, Arm64ShiftType.LSL, 12)
                : Arm64Operand.FromImmediate(imm12),
        };
    }

    public static Arm64Mnemonic GetAddSubtractMnemonic(bool isSubtract, bool setsFlags) => isSubtract
        ? setsFlags ? Arm64Mnemonic.SUBS : Arm64Mnemonic.SUB
        : setsFlags ? Arm64Mnemonic.ADDS : Arm64Mnemonic.ADD;

    private static Arm64Instruction MinMaxImmediate(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opAndS = instruction.GetBits(29, 2);
        var opc = instruction.GetBits(18, 4);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (opAndS != 0 || opc > 0b0011)
            return Arm64Instruction.Undefined;

        var isUnsigned = opc.TestBit(0);
        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = opc switch
            {
                0b0000 => Arm64Mnemonic.SMAX,
                0b0001 => Arm64Mnemonic.UMAX,
                0b0010 => Arm64Mnemonic.SMIN,
                _ => Arm64Mnemonic.UMIN,
            },
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromImmediate(isUnsigned ? instruction.GetBits(10, 8) : instruction.GetSignedBits(10, 8)),
        };
    }

    private static Arm64Instruction AddSubtractImmediateWithTags(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isSubtract = instruction.TestBit(30);
        var setsFlags = instruction.TestBit(29);
        var uimm6 = instruction.GetBits(16, 6);
        var uimm4 = instruction.GetBits(10, 4);

        if (!is64Bit || setsFlags)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = isSubtract ? Arm64Mnemonic.SUBG : Arm64Mnemonic.ADDG,
            MnemonicCategory = Arm64MnemonicCategory.MemoryTagging,
            Op0 = Arm64Operand.FromRegister(instruction.GetXOrSp(0)),
            Op1 = Arm64Operand.FromRegister(instruction.GetXOrSp(5)),
            Op2 = Arm64Operand.FromImmediate(uimm6 << Arm64CommonUtils.LOG2_TAG_GRANULE),
            Op3 = Arm64Operand.FromImmediate(uimm4),
        };
    }

    private static Arm64Instruction LogicalImmediate(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opc = instruction.GetBits(29, 2);
        var bitMask = instruction.GetBits(10, 13);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = instruction.GetBits(0, 5);

        if (!Arm64CommonUtils.TryDecodeBitMask(bitMask, is64Bit ? 64 : 32, out var immediate))
            return Arm64Instruction.Undefined;

        var mnemonic = opc switch
        {
            0b00 => Arm64Mnemonic.AND,
            0b01 => Arm64Mnemonic.ORR,
            0b10 => Arm64Mnemonic.EOR,
            _ => Arm64Mnemonic.ANDS,
        };

        //Only ANDS sets the flags, so it's the only one that can discard its result
        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;
        var regD = mnemonic == Arm64Mnemonic.ANDS
            ? baseReg + (int)rd
            : DisassembleExtensions.ToRegisterOrSp(rd, is64Bit);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.Math,
            Op0 = Arm64Operand.FromRegister(regD),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromImmediate((long)immediate),
        };
    }

    private static Arm64Instruction MoveWideImmediate(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opc = instruction.GetBits(29, 2);
        var hw = (int)instruction.GetBits(21, 2);
        var imm16 = instruction.GetBits(5, 16);
        var rd = (int)instruction.GetBits(0, 5);

        if (opc == 0b01 || !is64Bit && hw > 1)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = opc switch
            {
                0b00 => Arm64Mnemonic.MOVN,
                0b10 => Arm64Mnemonic.MOVZ,
                _ => Arm64Mnemonic.MOVK,
            },
            MnemonicCategory = Arm64MnemonicCategory.Move,
            Op0 = Arm64Operand.FromRegister((is64Bit ? Arm64Register.X0 : Arm64Register.W0) + rd),
            Op1 = hw == 0
                ? Arm64Operand.FromImmediate(imm16)
                : Arm64Operand.FromShiftedImmediate(imm16, Arm64ShiftType.LSL, hw * 16),
        };
    }

    private static Arm64Instruction Bitfield(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opc = instruction.GetBits(29, 2);
        var n = instruction.TestBit(22);
        var immr = instruction.GetBits(16, 6);
        var imms = instruction.GetBits(10, 6);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (opc == 0b11 || is64Bit != n)
            return Arm64Instruction.Undefined;

        if (!is64Bit && (immr > 31 || imms > 31))
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = opc switch
            {
                0b00 => Arm64Mnemonic.SBFM,
                0b01 => Arm64Mnemonic.BFM,
                _ => Arm64Mnemonic.UBFM,
            },
            MnemonicCategory = Arm64MnemonicCategory.Move,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromImmediate(immr),
            Op3 = Arm64Operand.FromImmediate(imms),
        };
    }

    //AUTIASPPC and AUTIBSPPC with a label (FEAT_PAuth_LR)
    private static Arm64Instruction AuthenticateWithSigningAddress(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var opc = instruction.GetBits(21, 2);
        var rd = instruction.GetBits(0, 5);

        if (!is64Bit || opc > 0b01 || rd != 0b11111)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = opc == 0b01 ? Arm64Mnemonic.AUTIBSPPC : Arm64Mnemonic.AUTIASPPC,
            MnemonicCategory = Arm64MnemonicCategory.PointerAuthentication,
            Op0 = Arm64Branches.GetSigningAddress(instruction),
        };
    }

    private static Arm64Instruction Extract(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var op21 = instruction.GetBits(29, 2);
        var n = instruction.TestBit(22);
        var o0 = instruction.TestBit(21);
        var rm = (int)instruction.GetBits(16, 5);
        var imms = instruction.GetBits(10, 6);
        var rn = (int)instruction.GetBits(5, 5);
        var rd = (int)instruction.GetBits(0, 5);

        if (op21 != 0 || o0 || is64Bit != n)
            return Arm64Instruction.Undefined;

        if (!is64Bit && imms > 31)
            return Arm64Instruction.Undefined;

        var baseReg = is64Bit ? Arm64Register.X0 : Arm64Register.W0;

        return new()
        {
            Mnemonic = Arm64Mnemonic.EXTR,
            MnemonicCategory = Arm64MnemonicCategory.GeneralDataProcessing,
            Op0 = Arm64Operand.FromRegister(baseReg + rd),
            Op1 = Arm64Operand.FromRegister(baseReg + rn),
            Op2 = Arm64Operand.FromRegister(baseReg + rm),
            Op3 = Arm64Operand.FromImmediate(imms),
        };
    }
}
