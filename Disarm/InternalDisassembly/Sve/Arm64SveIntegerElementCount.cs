namespace Disarm.InternalDisassembly;

/// <summary>
/// The SVE instructions that count the elements a predicate pattern selects, or add that count to a register.
/// </summary>
internal static class Arm64SveIntegerElementCount
{
    //Four element sizes per operation, from bytes to doublewords
    private static readonly Arm64Mnemonic[] CountMnemonics =
    {
        Arm64Mnemonic.CNTB, Arm64Mnemonic.CNTH, Arm64Mnemonic.CNTW, Arm64Mnemonic.CNTD,
    };

    private static readonly Arm64Mnemonic[] IncrementMnemonics =
    {
        Arm64Mnemonic.INCB, Arm64Mnemonic.INCH, Arm64Mnemonic.INCW, Arm64Mnemonic.INCD,
        Arm64Mnemonic.DECB, Arm64Mnemonic.DECH, Arm64Mnemonic.DECW, Arm64Mnemonic.DECD,
    };

    private static readonly Arm64Mnemonic[] SaturatingIncrementMnemonics =
    {
        Arm64Mnemonic.SQINCB, Arm64Mnemonic.SQINCH, Arm64Mnemonic.SQINCW, Arm64Mnemonic.SQINCD,
        Arm64Mnemonic.UQINCB, Arm64Mnemonic.UQINCH, Arm64Mnemonic.UQINCW, Arm64Mnemonic.UQINCD,
        Arm64Mnemonic.SQDECB, Arm64Mnemonic.SQDECH, Arm64Mnemonic.SQDECW, Arm64Mnemonic.SQDECD,
        Arm64Mnemonic.UQDECB, Arm64Mnemonic.UQDECH, Arm64Mnemonic.UQDECW, Arm64Mnemonic.UQDECD,
    };

    public static Arm64Instruction Disassemble(uint instruction) => instruction.TestBit(13) ? CountInScalar(instruction) : CountInVector(instruction);

    private static Arm64Instruction CountInVector(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        if (size == 0 || instruction.TestBit(12))
            return Arm64Instruction.Undefined;

        var register = Arm64SveInteger.GetVector(instruction, 0, size);

        if (!instruction.TestBit(20))
            return Arm64SveInteger.Create(SaturatingIncrementMnemonics[instruction.GetBits(10, 2) << 2 | size], register, GetElementCount(instruction));

        if (instruction.TestBit(11))
            return Arm64Instruction.Undefined;

        return Arm64SveInteger.Create(IncrementMnemonics[instruction.GetBits(10, 1) << 2 | size], register, GetElementCount(instruction));
    }

    private static Arm64Instruction CountInScalar(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var register = Arm64Operand.FromRegister(instruction.GetX(0));

        if (instruction.TestBit(12))
        {
            var mnemonic = SaturatingIncrementMnemonics[instruction.GetBits(10, 2) << 2 | size];
            if (instruction.TestBit(20))
                return Arm64SveInteger.Create(mnemonic, register, GetElementCount(instruction));

            //Saturating to 32 bits, after which the signed ones extend the result to 64
            var isUnsigned = instruction.TestBit(10);
            var wordRegister = Arm64Operand.FromRegister(instruction.GetW(0));
            return isUnsigned
                ? Arm64SveInteger.Create(mnemonic, wordRegister, GetElementCount(instruction))
                : Arm64SveInteger.Create(mnemonic, register, wordRegister, GetElementCount(instruction));
        }

        if (instruction.TestBit(11))
            return Arm64Instruction.Undefined;

        if (instruction.TestBit(20))
            return Arm64SveInteger.Create(IncrementMnemonics[instruction.GetBits(10, 1) << 2 | size], register, GetElementCount(instruction));

        return instruction.TestBit(10)
            ? Arm64Instruction.Undefined
            : Arm64SveInteger.Create(CountMnemonics[size], register, GetElementCount(instruction));
    }

    /// <summary>
    /// The pattern and what its count is multiplied by. Both are optional: all elements times one is no operand at all.
    /// </summary>
    private static Arm64Operand GetElementCount(uint instruction)
    {
        const uint allElements = 0b11111;
        var pattern = instruction.GetBits(5, 5);
        var multiplier = (int)instruction.GetBits(16, 4) + 1;

        if (multiplier != 1)
        {
            return Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SvePredicatePattern, pattern) with
            {
                ShiftType = Arm64ShiftType.MUL,
                ShiftAmount = multiplier,
            };
        }

        return pattern == allElements ? default : Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SvePredicatePattern, pattern);
    }
}
