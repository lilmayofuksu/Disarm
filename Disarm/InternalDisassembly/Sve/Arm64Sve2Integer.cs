namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE2 integer and cryptographic instructions, and the integer dot products (top bytes 0x44 and 0x45).
/// </summary>
internal static class Arm64Sve2Integer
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
