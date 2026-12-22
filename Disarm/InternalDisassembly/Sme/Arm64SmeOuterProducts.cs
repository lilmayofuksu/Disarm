namespace Disarm.InternalDisassembly;

/// <summary>
/// SME instructions that add an outer product to a tile, or subtract one from it.
/// </summary>
internal static class Arm64SmeOuterProducts
{
    /// <summary>
    /// Top bytes 0x80 (single and double-precision) and 0x81 (half-precision and BFloat16).
    /// </summary>
    public static Arm64Instruction DisassembleFloatingPoint(uint instruction)
    {
        if (!instruction.TestBit(23))
            return Arm64Instruction.Undefined;

        var isSubtraction = instruction.TestBit(4);
        var floatingPoint = isSubtraction ? Arm64Mnemonic.FMOPS : Arm64Mnemonic.FMOPA;
        var is64Bit = instruction.TestBit(22);

        if (!instruction.TestBit(24))
        {
            if (instruction.TestBit(21))
                return Arm64Instruction.Undefined;

            if (is64Bit)
                return CreateOuterProduct(instruction, floatingPoint, 3, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D);

            return CreateOuterProduct(instruction, instruction.TestBit(3) ? isSubtraction ? Arm64Mnemonic.BMOPS : Arm64Mnemonic.BMOPA : floatingPoint,
                2, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S);
        }

        if (is64Bit)
            return Arm64Instruction.Undefined;

        //Bit 21 tells FMOPA from BFMOPA, but it means the opposite in the widening and the non-widening forms
        var isNonWidening = instruction.TestBit(3);
        var brainFloatingPoint = isSubtraction ? Arm64Mnemonic.BFMOPS : Arm64Mnemonic.BFMOPA;
        return CreateOuterProduct(instruction, instruction.TestBit(21) == isNonWidening ? brainFloatingPoint : floatingPoint,
            isNonWidening ? 1 : 2, isNonWidening ? Arm64ArrangementSpecifier.H : Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H);
    }

    /// <summary>
    /// Top bytes 0xA0 and 0xA1 with bit 23 set: sums of 2 or 4 widened integer products.
    /// </summary>
    public static Arm64Instruction DisassembleInteger(uint instruction)
    {
        var isFirstUnsigned = instruction.TestBit(24);
        var isSecondUnsigned = instruction.TestBit(21);
        var isSubtraction = instruction.TestBit(4);
        var mnemonic = isFirstUnsigned
            ? isSecondUnsigned
                ? isSubtraction ? Arm64Mnemonic.UMOPS : Arm64Mnemonic.UMOPA
                : isSubtraction ? Arm64Mnemonic.USMOPS : Arm64Mnemonic.USMOPA
            : isSecondUnsigned
                ? isSubtraction ? Arm64Mnemonic.SUMOPS : Arm64Mnemonic.SUMOPA
                : isSubtraction ? Arm64Mnemonic.SMOPS : Arm64Mnemonic.SMOPA;

        if (instruction.TestBit(22))
            return CreateOuterProduct(instruction, mnemonic, 3, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H);

        if (!instruction.TestBit(3))
            return CreateOuterProduct(instruction, mnemonic, 2, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B);

        //The sums of 2 products don't mix signs, so bit 24 alone makes them unsigned
        if (isSecondUnsigned)
            return Arm64Instruction.Undefined;

        if (isFirstUnsigned)
            mnemonic = isSubtraction ? Arm64Mnemonic.UMOPS : Arm64Mnemonic.UMOPA;
        return CreateOuterProduct(instruction, mnemonic, 2, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H);
    }

    /// <summary>
    /// Bit 3 is part of the opcode when the tile number leaves it free, the bits between them have to be zero.
    /// </summary>
    private static Arm64Instruction CreateOuterProduct(uint instruction, Arm64Mnemonic mnemonic, int tileNumberBits, Arm64ArrangementSpecifier tileArrangement, Arm64ArrangementSpecifier sourceArrangement)
    {
        var bitsAboveTileNumber = tileNumberBits == 3 ? instruction.GetBits(3, 1) : instruction.GetBits(tileNumberBits, 3 - tileNumberBits);
        if (bitsAboveTileNumber != 0)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = Arm64SmeOperands.FromTile(instruction.GetBits(0, tileNumberBits), tileArrangement),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
            Op2 = Arm64Operand.FromPredicate(instruction.GetPredicate(13, 3), Arm64PredicateMode.Merging),
            Op3 = Arm64Operand.FromRegister(instruction.GetZ(5), sourceArrangement),
            Op4 = Arm64Operand.FromRegister(instruction.GetZ(16), sourceArrangement),
        };
    }
}
