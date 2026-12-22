namespace Disarm.InternalDisassembly;

/// <summary>
/// SME outer products, moves, tile operations, loads and stores (every top byte but 0xC1).
/// </summary>
internal static class Arm64SmeMatrix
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
