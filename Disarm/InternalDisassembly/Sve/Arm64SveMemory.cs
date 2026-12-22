namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE loads, stores and prefetches (top bytes 0x84 and up).
/// </summary>
internal static class Arm64SveMemory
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
