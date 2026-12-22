namespace Disarm.InternalDisassembly;

internal static class Arm64Hints
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var hintNumber = instruction.GetBits(5, 7); //CRm:op2

        var mnemonic = hintNumber switch
        {
            0b0000_000 => Arm64Mnemonic.NOP,
            0b0000_001 => Arm64Mnemonic.YIELD,
            0b0000_010 => Arm64Mnemonic.WFE,
            0b0000_011 => Arm64Mnemonic.WFI,
            0b0000_100 => Arm64Mnemonic.SEV,
            0b0000_101 => Arm64Mnemonic.SEVL,
            0b0000_110 => Arm64Mnemonic.DGH,
            0b0000_111 => Arm64Mnemonic.XPACLRI, //FEAT_PAUTH
            0b0001_000 => Arm64Mnemonic.PACIA1716,
            0b0001_010 => Arm64Mnemonic.PACIB1716,
            0b0001_100 => Arm64Mnemonic.AUTIA1716,
            0b0001_110 => Arm64Mnemonic.AUTIB1716,
            0b0010_000 => Arm64Mnemonic.ESB,
            0b0010_001 => Arm64Mnemonic.PSB,
            0b0010_010 => Arm64Mnemonic.TSB,
            0b0010_011 => Arm64Mnemonic.GCSB,
            0b0010_100 => Arm64Mnemonic.CSDB,
            0b0010_110 => Arm64Mnemonic.CLRBHB,
            0b0011_000 => Arm64Mnemonic.PACIAZ,
            0b0011_001 => Arm64Mnemonic.PACIASP,
            0b0011_010 => Arm64Mnemonic.PACIBZ,
            0b0011_011 => Arm64Mnemonic.PACIBSP,
            0b0011_100 => Arm64Mnemonic.AUTIAZ,
            0b0011_101 => Arm64Mnemonic.AUTIASP,
            0b0011_110 => Arm64Mnemonic.AUTIBZ,
            0b0011_111 => Arm64Mnemonic.AUTIBSP,
            0b0100_000 or 0b0100_010 or 0b0100_100 or 0b0100_110 => Arm64Mnemonic.BTI,
            0b0100_111 => Arm64Mnemonic.PACM, //FEAT_PAuth_LR
            0b0101_000 => Arm64Mnemonic.CHKFEAT,
            0b0110_000 or 0b0110_001 => Arm64Mnemonic.STSHH, //FEAT_PCDPHINT
            0b0110_010 or 0b0110_011 => Arm64Mnemonic.SHUH,
            0b0110_100 => Arm64Mnemonic.STCPH,
            _ => Arm64Mnemonic.HINT, //unallocated hints execute as nops, so just show the number
        };

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.Hint,
            Op0 = GetOperand(mnemonic, hintNumber),
        };
    }

    /// <summary>
    /// The encodings around those of the other hints, with a number of 16 bits (FEAT_HINTE). They execute as nops too when they aren't known.
    /// </summary>
    public static Arm64Instruction DisassembleExtended(uint instruction)
    {
        //L:op1:CRm:op2:Rt
        var hintNumber = instruction.GetBits(21, 1) << 15 | instruction.GetBits(16, 3) << 12 | instruction.GetBits(0, 12);

        return new()
        {
            Mnemonic = Arm64Mnemonic.HINTE,
            MnemonicCategory = Arm64MnemonicCategory.Hint,
            Op0 = Arm64Operand.FromImmediate(hintNumber),
        };
    }

    private static Arm64Operand GetOperand(Arm64Mnemonic mnemonic, uint hintNumber) => mnemonic switch
    {
        Arm64Mnemonic.HINT => Arm64Operand.FromImmediate(hintNumber),
        Arm64Mnemonic.BTI => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.BranchTargetKind, (hintNumber >> 1) & 0b11),
        Arm64Mnemonic.PSB or Arm64Mnemonic.TSB => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.TraceBarrierOption, hintNumber),
        Arm64Mnemonic.GCSB => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.GuardedControlStackBarrierOption, hintNumber),
        Arm64Mnemonic.STSHH => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SharedMemoryHintOption, hintNumber),
        Arm64Mnemonic.SHUH when hintNumber != 0b0110_010 => Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SharedMemoryHintOption, hintNumber),
        Arm64Mnemonic.CHKFEAT => Arm64Operand.FromRegister(Arm64Register.X16), //the only register it works on
        _ => default,
    };
}
