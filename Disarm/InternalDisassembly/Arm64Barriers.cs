namespace Disarm.InternalDisassembly;

internal static class Arm64Barriers
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op2 = instruction.GetBits(5, 3);
        var crm = instruction.GetBits(8, 4);

        switch (op2)
        {
            case 0b001 when (crm & 0b11) == 0b10: //FEAT_XS
                //The option is 16, 20, 24 or 28, of which only bits 2 and 3 are encoded
                return Create(Arm64Mnemonic.DSB, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.BarrierOptionNxs, 16 | (crm & 0b1100)));
            case 0b010:
                return Create(Arm64Mnemonic.CLREX, crm == 0b1111 ? default : Arm64Operand.FromImmediate(crm));
            case 0b011 when crm == 0: //FEAT_TME
                return Create(Arm64Mnemonic.TCOMMIT) with { MnemonicCategory = Arm64MnemonicCategory.System };
            case 0b100:
                return Create(Arm64Mnemonic.DSB, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.BarrierOption, crm));
            case 0b101:
                return Create(Arm64Mnemonic.DMB, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.BarrierOption, crm));
            case 0b110:
                return Create(Arm64Mnemonic.ISB, crm == 0b1111 ? default : Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.InstructionBarrierOption, crm));
            case 0b111:
                return Create(Arm64Mnemonic.SB);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic, Arm64Operand option = default) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.Barrier,
        Op0 = option,
    };
}
