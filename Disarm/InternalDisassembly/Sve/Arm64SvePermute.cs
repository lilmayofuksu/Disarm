namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE permutes, broadcasts and bitwise immediates (top byte 0x05).
/// </summary>
internal static class Arm64SvePermute
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }
}
