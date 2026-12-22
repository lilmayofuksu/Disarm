namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE compares, predicates and immediate arithmetic (top bytes 0x24 and 0x25).
/// </summary>
internal static class Arm64SvePredicate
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
