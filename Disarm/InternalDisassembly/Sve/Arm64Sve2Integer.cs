namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE2 integer and cryptographic instructions, and the integer dot products (top bytes 0x44 and 0x45).
/// This file picks the decoder and builds the operand layouts they share.
/// </summary>
internal static partial class Arm64Sve2Integer
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(24))
        {
            return instruction.TestBit(21)
                ? DisassembleNarrowingMatchHistogramAndCryptography(instruction)
                : DisassembleWideningPermuteShiftAndAccumulate(instruction);
        }

        if (instruction.TestBit(21))
            return DisassembleMultiplyByElement(instruction);

        return instruction.GetBits(13, 3) switch
        {
            0b100 => DisassemblePredicatedSaturatingAndHalving(instruction),
            0b101 => DisassemblePredicatedPairwiseAndUnary(instruction),
            0b110 or 0b111 => DisassembleClampAccumulateAndQuadwordPermute(instruction),
            _ => DisassembleMultiplyAdd(instruction),
        };
    }

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
    };

    /// <summary>
    /// Zd, Zn, where the sizes are 0 for B up to 4 for Q.
    /// </summary>
    private static Arm64Instruction CreateTwoVectors(uint instruction, Arm64Mnemonic mnemonic, uint destinationSize, uint sourceSize) => Create(mnemonic) with
    {
        Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64SveUtils.ToArrangement(destinationSize)),
        Op1 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(sourceSize)),
    };

    /// <summary>
    /// Zd, Zn, Zm, all of the same size.
    /// </summary>
    private static Arm64Instruction CreateThreeVectors(uint instruction, Arm64Mnemonic mnemonic, uint size) =>
        CreateThreeVectors(instruction, mnemonic, size, size, size);

    /// <summary>
    /// Zd, Zn, Zm with a size each.
    /// </summary>
    private static Arm64Instruction CreateThreeVectors(uint instruction, Arm64Mnemonic mnemonic, uint destinationSize, uint firstSize, uint secondSize) =>
        CreateTwoVectors(instruction, mnemonic, destinationSize, firstSize) with
        {
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(16), Arm64SveUtils.ToArrangement(secondSize)),
        };

    /// <summary>
    /// Zdn, Zdn, Zm, with Zm where Zn usually is.
    /// </summary>
    private static Arm64Instruction CreateDestructive(uint instruction, Arm64Mnemonic mnemonic, uint size)
    {
        var arrangement = Arm64SveUtils.ToArrangement(size);
        var destination = Arm64Operand.FromRegister(instruction.GetZ(0), arrangement);

        return Create(mnemonic) with
        {
            Op0 = destination,
            Op1 = destination,
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), arrangement),
        };
    }

    /// <summary>
    /// Zd, Pg/M or Pg/Z, Zn.
    /// </summary>
    private static Arm64Instruction CreatePredicatedUnary(uint instruction, Arm64Mnemonic mnemonic, Arm64PredicateMode mode, uint destinationSize, uint sourceSize) => Create(mnemonic) with
    {
        Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64SveUtils.ToArrangement(destinationSize)),
        Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), mode),
        Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(sourceSize)),
    };

    /// <summary>
    /// Zdn, Pg/M, Zdn, Zm.
    /// </summary>
    private static Arm64Instruction CreatePredicatedDestructive(uint instruction, Arm64Mnemonic mnemonic, uint size)
    {
        var arrangement = Arm64SveUtils.ToArrangement(size);
        var destination = Arm64Operand.FromRegister(instruction.GetZ(0), arrangement);

        return Create(mnemonic) with
        {
            Op0 = destination,
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
            Op2 = destination,
            Op3 = Arm64Operand.FromRegister(instruction.GetZ(5), arrangement),
        };
    }
}
