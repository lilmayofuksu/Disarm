namespace Disarm.InternalDisassembly;

/// <summary>
/// The SHA512, SHA3, SM3 and SM4 instructions.
/// </summary>
internal static class Arm64Cryptography
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.SimdCryptographic,
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }
}
