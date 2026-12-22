namespace Disarm.InternalDisassembly;

internal static class Arm64Branches
{
    public static Arm64Instruction ConditionalBranchImmediate(uint instruction) => new()
    {
        Mnemonic = instruction.TestBit(4) ? Arm64Mnemonic.BC : Arm64Mnemonic.B,
        MnemonicConditionCode = (Arm64ConditionCode)instruction.GetBits(0, 4),
        MnemonicCategory = Arm64MnemonicCategory.ConditionalBranch,
        Op0 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(5, 19) * 4L),
    };

    public static Arm64Instruction UnconditionalBranchImmediate(uint instruction) => new()
    {
        Mnemonic = instruction.TestBit(31) ? Arm64Mnemonic.BL : Arm64Mnemonic.B,
        MnemonicCategory = Arm64MnemonicCategory.Branch,
        Op0 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(0, 26) * 4L),
    };

    public static Arm64Instruction TestAndBranch(uint instruction)
    {
        //The highest bit of the bit number also decides the size of the register
        var is64Bit = instruction.TestBit(31);
        var bitToTest = instruction.GetBits(19, 5) | (is64Bit ? 32u : 0);

        return new()
        {
            Mnemonic = instruction.TestBit(24) ? Arm64Mnemonic.TBNZ : Arm64Mnemonic.TBZ,
            MnemonicCategory = Arm64MnemonicCategory.ConditionalBranch,
            Op0 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(0) : instruction.GetW(0)),
            Op1 = Arm64Operand.FromImmediate(bitToTest),
            Op2 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(5, 14) * 4L),
        };
    }

    public static Arm64Instruction CompareAndBranch(uint instruction) => new()
    {
        Mnemonic = instruction.TestBit(24) ? Arm64Mnemonic.CBNZ : Arm64Mnemonic.CBZ,
        MnemonicCategory = Arm64MnemonicCategory.ConditionalBranch,
        Op0 = Arm64Operand.FromRegister(instruction.TestBit(31) ? instruction.GetX(0) : instruction.GetW(0)),
        Op1 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(5, 19) * 4L),
    };

    /// <summary>
    /// Branches that compare a register with another register or an immediate, rather than with zero (FEAT_CMPBR).
    /// </summary>
    public static Arm64Instruction CompareValuesAndBranch(uint instruction)
    {
        var is64Bit = instruction.TestBit(31);
        var isImmediate = instruction.TestBit(24);
        var size = isImmediate ? 0 : instruction.GetBits(14, 2);

        //Bytes and halfwords are only taken from W registers. An immediate always has a 0 below it.
        var isAllocated = isImmediate ? !instruction.TestBit(14) : size == 0b00 || size != 0b01 && !is64Bit;
        if (!isAllocated)
            return Arm64Instruction.Undefined;

        //LT and LE are GT and GE with the registers swapped, so they have no encoding. An immediate can't be swapped but it can be off by one,
        //so it has GT and LT instead. The same goes for the unsigned conditions. Assemblers accept the others, disassembly never has them.
        var condition = instruction.GetBits(21, 3) switch
        {
            0b000 => Arm64ConditionCode.GT,
            0b001 => isImmediate ? Arm64ConditionCode.LT : Arm64ConditionCode.GE,
            0b010 => Arm64ConditionCode.HI,
            0b011 => isImmediate ? Arm64ConditionCode.CC : Arm64ConditionCode.CS,
            0b110 => Arm64ConditionCode.EQ,
            0b111 => Arm64ConditionCode.NE,
            _ => Arm64ConditionCode.NONE,
        };

        if (condition == Arm64ConditionCode.NONE)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = GetCompareAndBranchMnemonic(size, condition),
            MnemonicConditionCode = condition,
            MnemonicCategory = Arm64MnemonicCategory.ConditionalBranch,
            Op0 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(0) : instruction.GetW(0)),
            Op1 = isImmediate
                ? Arm64Operand.FromImmediate(instruction.GetBits(15, 6))
                : Arm64Operand.FromRegister(is64Bit ? instruction.GetX(16) : instruction.GetW(16)),
            Op2 = Arm64Operand.FromPcRelative(instruction.GetSignedBits(5, 9) * 4L),
        };
    }

    private static Arm64Mnemonic GetCompareAndBranchMnemonic(uint size, Arm64ConditionCode condition) => (size, condition) switch
    {
        (0b00, Arm64ConditionCode.GT) => Arm64Mnemonic.CBGT,
        (0b00, Arm64ConditionCode.GE) => Arm64Mnemonic.CBGE,
        (0b00, Arm64ConditionCode.LT) => Arm64Mnemonic.CBLT,
        (0b00, Arm64ConditionCode.HI) => Arm64Mnemonic.CBHI,
        (0b00, Arm64ConditionCode.CS) => Arm64Mnemonic.CBHS,
        (0b00, Arm64ConditionCode.CC) => Arm64Mnemonic.CBLO,
        (0b00, Arm64ConditionCode.EQ) => Arm64Mnemonic.CBEQ,
        (0b00, Arm64ConditionCode.NE) => Arm64Mnemonic.CBNE,
        (0b10, Arm64ConditionCode.GT) => Arm64Mnemonic.CBBGT,
        (0b10, Arm64ConditionCode.GE) => Arm64Mnemonic.CBBGE,
        (0b10, Arm64ConditionCode.HI) => Arm64Mnemonic.CBBHI,
        (0b10, Arm64ConditionCode.CS) => Arm64Mnemonic.CBBHS,
        (0b10, Arm64ConditionCode.EQ) => Arm64Mnemonic.CBBEQ,
        (0b10, Arm64ConditionCode.NE) => Arm64Mnemonic.CBBNE,
        (0b11, Arm64ConditionCode.GT) => Arm64Mnemonic.CBHGT,
        (0b11, Arm64ConditionCode.GE) => Arm64Mnemonic.CBHGE,
        (0b11, Arm64ConditionCode.HI) => Arm64Mnemonic.CBHHI,
        (0b11, Arm64ConditionCode.CS) => Arm64Mnemonic.CBHHS,
        (0b11, Arm64ConditionCode.EQ) => Arm64Mnemonic.CBHEQ,
        (0b11, Arm64ConditionCode.NE) => Arm64Mnemonic.CBHNE,
        _ => Arm64Mnemonic.INVALID,
    };

    /// <summary>
    /// RETAASPPC and RETABSPPC with a label: the address of the instruction that signed the return address, which is part of the signature (FEAT_PAuth_LR).
    /// </summary>
    public static Arm64Instruction ReturnWithSigningAddress(uint instruction)
    {
        var opc = instruction.GetBits(21, 3);
        var op2 = instruction.GetBits(0, 5);

        if (opc > 0b001 || op2 != 0b11111)
            return Arm64Instruction.Undefined;

        return CreateReturn(opc == 0b001 ? Arm64Mnemonic.RETABSPPC : Arm64Mnemonic.RETAASPPC) with { Op0 = GetSigningAddress(instruction) };
    }

    /// <summary>
    /// The label of an instruction that authenticates the return address. The one that signed it comes first, so the offset is always subtracted.
    /// </summary>
    public static Arm64Operand GetSigningAddress(uint instruction) => Arm64Operand.FromPcRelative(-4L * instruction.GetBits(5, 16));

    public static Arm64Instruction UnconditionalBranchRegister(uint instruction)
    {
        var opc = instruction.GetBits(21, 4);
        var op2 = instruction.GetBits(16, 5);
        var op3 = instruction.GetBits(10, 6);
        var rn = instruction.GetBits(5, 5);
        var op4 = instruction.GetBits(0, 5);

        if (opc == 0b0111)
            return ExitExceptionLikeVector(instruction);

        //op3 is either 0 or one of the two pointer authentication keys (FEAT_PAuth)
        if (op2 != 0b11111 || op3 is not (0b000000 or 0b000010 or 0b000011))
            return Arm64Instruction.Undefined;

        var isAuthenticated = op3 != 0;
        var usesKeyB = op3 == 0b000011;

        //opc 100x authenticates with a modifier register in op4. The others have a fixed value there.
        if (opc is 0b1000 or 0b1001)
        {
            if (!isAuthenticated)
                return Arm64Instruction.Undefined;

            var isCall = opc == 0b1001;
            return new()
            {
                Mnemonic = isCall
                    ? usesKeyB ? Arm64Mnemonic.BLRAB : Arm64Mnemonic.BLRAA
                    : usesKeyB ? Arm64Mnemonic.BRAB : Arm64Mnemonic.BRAA,
                MnemonicCategory = Arm64MnemonicCategory.Branch,
                Op0 = Arm64Operand.FromRegister(instruction.GetX(5)),
                Op1 = Arm64Operand.FromRegister(instruction.GetXOrSp(0)),
            };
        }

        //A register after the return address was signed with its own address too, which is in that register (FEAT_PAuth_LR)
        if (opc == 0b0010 && isAuthenticated && rn == 0b11111 && op4 != 0b11111)
            return CreateReturn(usesKeyB ? Arm64Mnemonic.RETABSPPCR : Arm64Mnemonic.RETAASPPCR) with { Op0 = Arm64Operand.FromRegister(instruction.GetX(0)) };

        if (op4 != (isAuthenticated ? 0b11111u : 0))
            return Arm64Instruction.Undefined;

        switch (opc)
        {
            case 0b0000:
                return new()
                {
                    Mnemonic = !isAuthenticated ? Arm64Mnemonic.BR : usesKeyB ? Arm64Mnemonic.BRABZ : Arm64Mnemonic.BRAAZ,
                    MnemonicCategory = Arm64MnemonicCategory.Branch,
                    Op0 = Arm64Operand.FromRegister(instruction.GetX(5)),
                };
            case 0b0001:
                return new()
                {
                    Mnemonic = !isAuthenticated ? Arm64Mnemonic.BLR : usesKeyB ? Arm64Mnemonic.BLRABZ : Arm64Mnemonic.BLRAAZ,
                    MnemonicCategory = Arm64MnemonicCategory.Branch,
                    Op0 = Arm64Operand.FromRegister(instruction.GetX(5)),
                };
            case 0b0010 when !isAuthenticated:
                //By default, ret returns to the caller, the address of which is in X30, however X30 can be overriden by providing a register in rn.
                //As X30 is the default, we don't need to disassemble to it explicitly.
                return new()
                {
                    Mnemonic = Arm64Mnemonic.RET,
                    MnemonicCategory = Arm64MnemonicCategory.Return,
                    Op0 = rn == 30 ? default : Arm64Operand.FromRegister(instruction.GetX(5)),
                };
            case 0b0010 when rn == 0b11111:
                return CreateReturn(usesKeyB ? Arm64Mnemonic.RETAB : Arm64Mnemonic.RETAA);
            case 0b0100 when rn == 0b11111:
                return CreateReturn(!isAuthenticated ? Arm64Mnemonic.ERET : usesKeyB ? Arm64Mnemonic.ERETAB : Arm64Mnemonic.ERETAA);
            case 0b0101 when rn == 0b11111 && !isAuthenticated:
                //Debug restore process state: leaves debug state, so it only means something to a debugger
                return CreateReturn(Arm64Mnemonic.DRPS);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    //TEXIT (FEAT_TEV)
    private static Arm64Instruction ExitExceptionLikeVector(uint instruction)
    {
        const uint fixedBits = 0xFFFF_FBFF;
        const uint fixedValue = 0xD6FF_03E0;

        return (instruction & fixedBits) == fixedValue
            ? CreateReturn(Arm64Mnemonic.TEXIT) with { Op0 = Arm64System.GetTIndexHint(instruction.TestBit(10)) }
            : Arm64Instruction.Undefined;
    }

    private static Arm64Instruction CreateReturn(Arm64Mnemonic mnemonic) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.Return,
    };
}
