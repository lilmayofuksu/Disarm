namespace Disarm.InternalDisassembly;

internal static class Arm64Simd
{
    //I hate this entire table.
    
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var op0 = (instruction >> 28) & 0b1111; //Bits 28-31
        //25-27 must be 111
        var op1 = (instruction >> 23) & 0b11; //Bits 23-24
        var op2 = (instruction >> 19) & 0b1111; //Bits 19-22
        var op3 = (instruction >> 10) & 0b1_1111_1111; //Bits 10-18

        //Masks for op0
        if (op0.TestPattern(0b1001, 0))
        {
            //0xx0 family: Advanced SIMD (non-scalar)
            return IsVectorArithmetic(instruction) ? Arm64VectorArithmetic.Disassemble(instruction) : Arm64NonScalarAdvancedSimd.Disassemble(instruction);
        }

        if (op0.TestPattern(0b1101, 0b0101))
        {
            //01x1 family: Advanced SIMD (scalar)
            return Arm64ScalarAdvancedSimd.Disassemble(instruction);
        }

        if (op0.TestPattern(0b1001, 0b1000))
            return Arm64Cryptography.Disassemble(instruction);

        if (op0.TestPattern(0b0101, 0b0001))
        {
            //x0x1: Floating point family - either conversion two/from integer/fixed-point, or some general floating-point instruction
            
            if (op1.TestBit(1))
                //Only one with bit 24 set
                return Arm64FloatingPoint.DataProcessingThreeSource(instruction);

            //Get the two conversion types out first
            
            if (!op2.TestBit(2))
                //Only one with bit 20 clear
                return Arm64FloatingPoint.ConversionToAndFromFixedPoint(instruction);

            if ((op3 & 0b11_1111) == 0)
                return Arm64FloatingPoint.ConversionToAndFromInteger(instruction);

            if ((op3 & 0b1_1111) == 0b1_0000)
                return Arm64FloatingPoint.DataProcessingOneSource(instruction);
            
            if((op3 & 0b1111) == 0b1000)
                return Arm64FloatingPoint.Compare(instruction);

            if ((op3 & 0b111) == 0b100)
                return Arm64FloatingPoint.Immediate(instruction);

            return (op3 & 0b11) switch
            {
                0b01 => Arm64FloatingPoint.ConditionalCompare(instruction),
                0b10 => Arm64FloatingPoint.DataProcessingTwoSource(instruction),
                0b11 => Arm64FloatingPoint.ConditionalSelect(instruction),
                _ => throw new("Impossible op3"),
            };
        }

        throw new Arm64UndefinedInstructionException($"Unimplemented SIMD instruction. Op0: {op0}, Op1: {op1}, Op2: {op2}, Op3: {op3}");
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        var op0 = encoding >> 28;

        if (op0.TestPattern(0b1101, 0b0101))
            Arm64ScalarSimdAliases.RemapAlias(ref instruction, encoding);
        else if (op0.TestPattern(0b0101, 0b0001))
            Arm64FloatingPointAliases.RemapAlias(ref instruction, encoding);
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
