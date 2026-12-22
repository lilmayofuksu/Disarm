namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of scalar SIMD instructions.
/// </summary>
internal static class Arm64ScalarSimdAliases
{
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        //DUP (element) is always written as MOV (scalar)
        if (instruction.Mnemonic == Arm64Mnemonic.DUP)
            instruction.Mnemonic = Arm64Mnemonic.MOV;
    }
}
