namespace Disarm.InternalDisassembly;

/// <summary>
/// SME2 instructions on groups of vectors and on ZA vector groups (top byte 0xC1).
/// </summary>
internal static class Arm64SmeMultiVector
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        return new()
        {
            Mnemonic = Arm64Mnemonic.UNIMPLEMENTED,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }
}
