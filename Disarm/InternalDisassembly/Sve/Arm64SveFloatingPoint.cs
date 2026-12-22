namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE floating-point instructions (top bytes 0x64 and 0x65).
/// </summary>
internal static class Arm64SveFloatingPoint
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
