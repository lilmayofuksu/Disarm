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

        var mnemonic = (opc << 2 | ll) switch
        {
            0b000_01 => Arm64Mnemonic.SVC,
            0b000_10 => Arm64Mnemonic.HVC,
            0b000_11 => Arm64Mnemonic.SMC,
            0b001_00 => Arm64Mnemonic.BRK,
            0b010_00 => Arm64Mnemonic.HLT,
            0b011_00 => Arm64Mnemonic.TCANCEL,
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
}
