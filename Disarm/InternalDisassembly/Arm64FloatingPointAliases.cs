namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of scalar floating-point instructions.
/// </summary>
internal static class Arm64FloatingPointAliases
{
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        //None of them has an alias
    }
}
