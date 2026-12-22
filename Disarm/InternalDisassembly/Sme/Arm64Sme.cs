namespace Disarm.InternalDisassembly;

internal static class Arm64Sme
{
    public static Arm64Instruction Disassemble(uint instruction) => instruction >> 24 == 0xC1
        ? Arm64SmeMultiVector.Disassemble(instruction)
        : Arm64SmeMatrix.Disassemble(instruction);

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        //The multi-vector instructions have no aliases
        if (encoding >> 24 != 0xC1)
            Arm64SmeMatrix.RemapAlias(ref instruction, encoding);
    }
}
