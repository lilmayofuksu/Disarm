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

    public static Arm64Instruction UnconditionalBranchRegister(uint instruction)
    {
        var opc = instruction.GetBits(21, 4);
        var op2 = instruction.GetBits(16, 5);
        var op3 = instruction.GetBits(10, 6);
        var rn = instruction.GetBits(5, 5);
        var op4 = instruction.GetBits(0, 5);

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

    private static Arm64Instruction CreateReturn(Arm64Mnemonic mnemonic) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.Return,
    };
}
