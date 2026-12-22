namespace Disarm.InternalDisassembly;

internal static class Arm64Pstate
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op1 = instruction.GetBits(16, 3);
        var crm = instruction.GetBits(8, 4);
        var op2 = instruction.GetBits(5, 3);

        switch (op1 << 3 | op2)
        {
            case 0b000_000 when crm == 0:
                return Create(Arm64Mnemonic.CFINV);
            case 0b000_001:
                return Create(Arm64Mnemonic.XAFLAG);
            case 0b000_010:
                return Create(Arm64Mnemonic.AXFLAG);

            //UAO, PAN and SPSel, SSBS and DIT, TCO, DAIFSet and DAIFClr
            case 0b000_011 or 0b000_100 or 0b000_101 or 0b011_001 or 0b011_010 or 0b011_100 or 0b011_110 or 0b011_111:
                return MoveImmediate(instruction, 4);

            //ALLINT and PM, then SVCRSM, SVCRZA and SVCRSMZA: the high bits of CRm select one, so only a single bit is left for the value
            case 0b001_000 when crm <= 0b0011:
            case 0b011_011 when crm is >= 0b0010 and <= 0b0111:
                return MoveImmediate(instruction, 1);

            default:
                return Arm64Instruction.Undefined;
        }
    }

    //MSR <pstatefield>, #<imm>
    private static Arm64Instruction MoveImmediate(uint instruction, int immediateSize)
    {
        var immediate = instruction.GetBits(8, immediateSize);
        var field = (instruction ^ immediate << 8).GetBits(5, 14); //op1:CRn:CRm:op2, without the immediate

        return Create(Arm64Mnemonic.MSR) with
        {
            Op0 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.ProcessStateField, field),
            Op1 = Arm64Operand.FromImmediate(immediate),
        };
    }

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.Pstate,
    };
}
