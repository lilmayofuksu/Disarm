namespace Disarm.InternalDisassembly;

internal static class Arm64ExceptionGeneration
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var opc = instruction.GetBits(21, 3);
        var imm16 = instruction.GetBits(5, 16);
        var op2 = instruction.GetBits(2, 3);
        var ll = instruction.GetBits(0, 2);

        if (op2 != 0)
            return Arm64Instruction.Undefined;

        if (opc == 0b111 && ll == 0)
            return EnterExceptionLikeVector(instruction);

        var mnemonic = (opc << 2 | ll) switch
        {
            0b000_01 => Arm64Mnemonic.SVC,
            0b000_10 => Arm64Mnemonic.HVC,
            0b000_11 => Arm64Mnemonic.SMC,
            0b001_00 => Arm64Mnemonic.BRK,
            0b010_00 => Arm64Mnemonic.HLT,
            0b101_01 => Arm64Mnemonic.DCPS1,
            0b101_10 => Arm64Mnemonic.DCPS2,
            0b101_11 => Arm64Mnemonic.DCPS3,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //The immediate of DCPS1, DCPS2 and DCPS3 is optional, and 0 is its default
        var isImmediateOmitted = opc == 0b101 && imm16 == 0;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.Exception,
            Op0 = isImmediateOmitted ? default : Arm64Operand.FromImmediate(imm16),
        };
    }

    //TENTER (FEAT_TEV)
    private static Arm64Instruction EnterExceptionLikeVector(uint instruction)
    {
        if (instruction.GetBits(18, 3) != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.TENTER,
            MnemonicCategory = Arm64MnemonicCategory.Exception,
            Op0 = Arm64Operand.FromImmediate(instruction.GetBits(5, 7)),
            Op1 = Arm64System.GetTIndexHint(instruction.TestBit(17)),
        };
    }
}
