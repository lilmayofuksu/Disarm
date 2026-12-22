namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE integer and bitwise arithmetic, shifts, element counts (top byte 0x04).
/// </summary>
internal static class Arm64SveInteger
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
