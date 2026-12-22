namespace Disarm.InternalDisassembly;

internal static class Arm64Sve
{
    public static Arm64Instruction Disassemble(uint instruction) => (instruction >> 24) switch
    {
        0x04 => Arm64SveInteger.Disassemble(instruction),
        0x05 => Arm64SvePermute.Disassemble(instruction),
        0x24 or 0x25 => Arm64SvePredicate.Disassemble(instruction),
        0x44 or 0x45 => Arm64Sve2Integer.Disassemble(instruction),
        0x64 or 0x65 => Arm64SveFloatingPoint.Disassemble(instruction),
        _ => Arm64SveMemory.Disassemble(instruction),
    };

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (encoding >> 24)
        {
            case 0x04: Arm64SveInteger.RemapAlias(ref instruction, encoding); break;
            case 0x05: Arm64SvePermute.RemapAlias(ref instruction, encoding); break;
            case 0x24 or 0x25: Arm64SvePredicate.RemapAlias(ref instruction, encoding); break;
            case 0x44 or 0x45: Arm64Sve2Integer.RemapAlias(ref instruction, encoding); break;
            case 0x64 or 0x65: Arm64SveFloatingPoint.RemapAlias(ref instruction, encoding); break;
            default: Arm64SveMemory.RemapAlias(ref instruction, encoding); break;
        }
    }
}
