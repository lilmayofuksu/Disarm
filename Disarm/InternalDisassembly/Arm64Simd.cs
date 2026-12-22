namespace Disarm.InternalDisassembly;

internal static class Arm64Simd
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op0 = instruction >> 28;

        if (op0.TestPattern(0b1001, 0))
            return IsVectorArithmetic(instruction) ? Arm64VectorArithmetic.Disassemble(instruction) : Arm64NonScalarAdvancedSimd.Disassemble(instruction);

        if (op0.TestPattern(0b1101, 0b0101))
            return Arm64ScalarAdvancedSimd.Disassemble(instruction);

        if (op0.TestPattern(0b0101, 0b0001))
            return Arm64FloatingPoint.Disassemble(instruction);

        if (op0.TestPattern(0b1001, 0b1000))
            return Arm64Cryptography.Disassemble(instruction);

        return Arm64Instruction.Undefined;
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        var op0 = encoding >> 28;

        //Scalar floating-point instructions have no aliases
        if (op0.TestPattern(0b0101, 0b0001))
            return;

        if (op0.TestPattern(0b1101, 0b0101))
            Arm64ScalarSimdAliases.RemapAlias(ref instruction, encoding);
        else if (op0.TestPattern(0b1001, 0b1000))
            Arm64Cryptography.RemapAlias(ref instruction, encoding);
        else if (IsVectorArithmetic(encoding))
            Arm64VectorArithmetic.RemapAlias(ref instruction, encoding);
        else
            Arm64NonScalarSimdAliases.RemapAlias(ref instruction, encoding);
    }

    /// <summary>
    /// Tells the vector instructions with three registers, or two and an element, from the other ones.
    /// </summary>
    private static bool IsVectorArithmetic(uint instruction)
    {
        //By element
        if (instruction.TestBit(24))
            return !instruction.TestBit(10);

        //Three registers of the same size, or of different sizes
        if (instruction.TestBit(21))
            return instruction.TestBit(10) || !instruction.TestBit(11);

        //Three registers, FP16 and extensions. The copies share this space.
        var isCopy = instruction.GetBits(22, 2) == 0 && !instruction.TestBit(15);
        return instruction.TestBit(10) && !isCopy;
    }
}
