namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of the vector instructions in <see cref="Arm64NonScalarAdvancedSimd"/>.
/// </summary>
internal static class Arm64NonScalarSimdAliases
{
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.INS:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                break;
            //Bytes and halfwords are zero extended, larger elements fill the register they go to
            case Arm64Mnemonic.UMOV when instruction.Op1VectorElement.Width is Arm64VectorElementWidth.S or Arm64VectorElementWidth.D:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                break;
            case Arm64Mnemonic.NOT:
                instruction.Mnemonic = Arm64Mnemonic.MVN;
                break;
            case Arm64Mnemonic.SSHLL when instruction.Op2Imm == 0:
                RemapToExtendLong(ref instruction, Arm64Mnemonic.SXTL);
                break;
            case Arm64Mnemonic.SSHLL2 when instruction.Op2Imm == 0:
                RemapToExtendLong(ref instruction, Arm64Mnemonic.SXTL2);
                break;
            case Arm64Mnemonic.USHLL when instruction.Op2Imm == 0:
                RemapToExtendLong(ref instruction, Arm64Mnemonic.UXTL);
                break;
            case Arm64Mnemonic.USHLL2 when instruction.Op2Imm == 0:
                RemapToExtendLong(ref instruction, Arm64Mnemonic.UXTL2);
                break;
        }
    }

    private static void RemapToExtendLong(ref Arm64Instruction instruction, Arm64Mnemonic mnemonic)
    {
        instruction.Mnemonic = mnemonic;
        instruction.Op2 = default;
    }
}
