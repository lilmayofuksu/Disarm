namespace Disarm.InternalDisassembly;

/// <summary>
/// SME instructions that add an outer product to a tile, or subtract one from it.
/// </summary>
internal static class Arm64SmeOuterProducts
{
    //The integer ones are in the order of bits 24 and 21, which make the elements of the first and the second vector unsigned
    private static readonly Arm64Mnemonic[] IntegerSums = { Arm64Mnemonic.SMOPA, Arm64Mnemonic.SUMOPA, Arm64Mnemonic.USMOPA, Arm64Mnemonic.UMOPA };
    private static readonly Arm64Mnemonic[] IntegerDifferences = { Arm64Mnemonic.SMOPS, Arm64Mnemonic.SUMOPS, Arm64Mnemonic.USMOPS, Arm64Mnemonic.UMOPS };
    private static readonly Arm64Mnemonic[] QuarterTileSums = { Arm64Mnemonic.SMOP4A, Arm64Mnemonic.SUMOP4A, Arm64Mnemonic.USMOP4A, Arm64Mnemonic.UMOP4A };
    private static readonly Arm64Mnemonic[] QuarterTileDifferences = { Arm64Mnemonic.SMOP4S, Arm64Mnemonic.SUMOP4S, Arm64Mnemonic.USMOP4S, Arm64Mnemonic.UMOP4S };
    private static readonly Arm64Mnemonic[] SparseSums = { Arm64Mnemonic.STMOPA, Arm64Mnemonic.SUTMOPA, Arm64Mnemonic.USTMOPA, Arm64Mnemonic.UTMOPA };

    /// <summary>
    /// Top bytes 0x80 and 0x81: everything but the integer outer products of whole vectors and the ones with a doubleword result.
    /// </summary>
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction.TestBit(23))
            return DisassembleFloatingPoint(instruction);

        return instruction.TestBit(22) ? DisassembleSparse(instruction) : DisassembleQuarterTile(instruction);
    }

    /// <summary>
    /// Top bytes 0xA0 and 0xA1 with bit 23 set: sums of 2 or 4 widened integer products.
    /// </summary>
    public static Arm64Instruction DisassembleInteger(uint instruction)
    {
        var isSubtraction = instruction.TestBit(4);

        if (instruction.TestBit(22))
        {
            return instruction.TestBit(3)
                ? CreateQuarterTile(instruction, (isSubtraction ? QuarterTileDifferences : QuarterTileSums)[GetSigns(instruction)], Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H)
                : Create(instruction, (isSubtraction ? IntegerDifferences : IntegerSums)[GetSigns(instruction)], Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H);
        }

        if (!TryGetIntegerSources(instruction, out var signs, out var sourceArrangement))
            return Arm64Instruction.Undefined;

        return Create(instruction, (isSubtraction ? IntegerDifferences : IntegerSums)[signs], Arm64ArrangementSpecifier.S, sourceArrangement);
    }

    private static Arm64Instruction DisassembleFloatingPoint(uint instruction)
    {
        var isSubtraction = instruction.TestBit(4);
        var floatingPoint = isSubtraction ? Arm64Mnemonic.FMOPS : Arm64Mnemonic.FMOPA;

        if (instruction.TestBit(22))
        {
            if (instruction.TestBit(24) || instruction.TestBit(21))
                return Arm64Instruction.Undefined;

            return instruction.TestBit(3)
                ? CreateQuarterTile(instruction, isSubtraction ? Arm64Mnemonic.FMOP4S : Arm64Mnemonic.FMOP4A, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D)
                : Create(instruction, floatingPoint, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D);
        }

        //The outer products of bits take the place that the other instructions leave free
        if (!instruction.TestBit(24) && !instruction.TestBit(21) && instruction.TestBit(3))
            return Create(instruction, isSubtraction ? Arm64Mnemonic.BMOPS : Arm64Mnemonic.BMOPA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S);

        if (!TryGetFloatingPointElements(instruction, out var isBrainFloat, out var tileArrangement, out var sourceArrangement)
            || isSubtraction && sourceArrangement == Arm64ArrangementSpecifier.B)
            return Arm64Instruction.Undefined;

        var brainFloat = isSubtraction ? Arm64Mnemonic.BFMOPS : Arm64Mnemonic.BFMOPA;
        return Create(instruction, isBrainFloat ? brainFloat : floatingPoint, tileArrangement, sourceArrangement);
    }

    /// <summary>
    /// Outer products that fill a quarter of the tile for each pair of source vectors.
    /// </summary>
    private static Arm64Instruction DisassembleQuarterTile(uint instruction)
    {
        var isSubtraction = instruction.TestBit(4);

        if (instruction.TestBit(15))
        {
            if (!TryGetIntegerSources(instruction, out var signs, out var integerArrangement))
                return Arm64Instruction.Undefined;

            return CreateQuarterTile(instruction, (isSubtraction ? QuarterTileDifferences : QuarterTileSums)[signs], Arm64ArrangementSpecifier.S, integerArrangement);
        }

        if (!TryGetFloatingPointElements(instruction, out var isBrainFloat, out var tileArrangement, out var sourceArrangement)
            || isSubtraction && sourceArrangement == Arm64ArrangementSpecifier.B)
            return Arm64Instruction.Undefined;

        Arm64Mnemonic mnemonic;
        if (isBrainFloat)
            mnemonic = isSubtraction ? Arm64Mnemonic.BFMOP4S : Arm64Mnemonic.BFMOP4A;
        else
            mnemonic = isSubtraction ? Arm64Mnemonic.FMOP4S : Arm64Mnemonic.FMOP4A;
        return CreateQuarterTile(instruction, mnemonic, tileArrangement, sourceArrangement);
    }

    /// <summary>
    /// Outer products with structured sparsity: a part of the last vector tells which elements of the first two are used.
    /// </summary>
    private static Arm64Instruction DisassembleSparse(uint instruction)
    {
        Arm64Mnemonic mnemonic;
        Arm64ArrangementSpecifier tileArrangement;
        Arm64ArrangementSpecifier sourceArrangement;

        if (instruction.TestBit(15))
        {
            if (!TryGetIntegerSources(instruction, out var signs, out sourceArrangement))
                return Arm64Instruction.Undefined;

            mnemonic = SparseSums[signs];
            tileArrangement = Arm64ArrangementSpecifier.S;
        }
        else
        {
            if (!TryGetFloatingPointElements(instruction, out var isBrainFloat, out tileArrangement, out sourceArrangement))
                return Arm64Instruction.Undefined;

            mnemonic = isBrainFloat ? Arm64Mnemonic.BFTMOPA : Arm64Mnemonic.FTMOPA;
        }

        if (instruction.GetBits(13, 2) != 0 || !TryGetTile(instruction, tileArrangement, out var tile))
            return Arm64Instruction.Undefined;

        //The last vector is one of Z20 to Z23 and Z28 to Z31
        var zk = 20 + instruction.GetBits(10, 2) + (instruction.GetBits(12, 1) << 3);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = tile,
            Op1 = Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)(instruction.GetBits(6, 4) << 1), 2, sourceArrangement),
            Op2 = Arm64Operand.FromRegister(instruction.GetZ(16), sourceArrangement),
            Op3 = Arm64Operand.FromElement(Arm64Register.Z0 + (int)zk, Arm64ArrangementSpecifier.None, (int)instruction.GetBits(4, 2)),
        };
    }

    /// <summary>
    /// The elements of the outer products with a tile of single-precision or smaller elements, which bits 24, 21 and 3 select in all of them.
    /// </summary>
    private static bool TryGetFloatingPointElements(uint instruction, out bool isBrainFloat, out Arm64ArrangementSpecifier tileArrangement, out Arm64ArrangementSpecifier sourceArrangement)
    {
        var isHalfPrecisionTile = instruction.TestBit(3);
        var isAlternative = instruction.TestBit(21);
        tileArrangement = isHalfPrecisionTile ? Arm64ArrangementSpecifier.H : Arm64ArrangementSpecifier.S;

        if (instruction.TestBit(24))
        {
            //Bit 21 tells half-precision numbers from BFloat16, but it means the opposite in the widening and the non-widening forms
            isBrainFloat = isAlternative == isHalfPrecisionTile;
            sourceArrangement = Arm64ArrangementSpecifier.H;
            return true;
        }

        isBrainFloat = false;
        sourceArrangement = isAlternative ? Arm64ArrangementSpecifier.B : Arm64ArrangementSpecifier.S;
        return isAlternative || !isHalfPrecisionTile;
    }

    /// <summary>
    /// The elements of the integer outer products with a tile of words: sums of 4 products of bytes, or with bit 3 set, of 2 products of halfwords.
    /// </summary>
    private static bool TryGetIntegerSources(uint instruction, out int signs, out Arm64ArrangementSpecifier sourceArrangement)
    {
        signs = GetSigns(instruction);
        if (!instruction.TestBit(3))
        {
            sourceArrangement = Arm64ArrangementSpecifier.B;
            return true;
        }

        //The sums of 2 products don't mix signs, so bit 24 alone makes them unsigned
        sourceArrangement = Arm64ArrangementSpecifier.H;
        signs = instruction.TestBit(24) ? 0b11 : 0b00;
        return !instruction.TestBit(21);
    }

    /// <summary>
    /// Whether the elements of the first (bit 1) and the second vector (bit 0) are unsigned.
    /// </summary>
    private static int GetSigns(uint instruction) => (int)(instruction.GetBits(24, 1) << 1 | instruction.GetBits(21, 1));

    /// <summary>
    /// There are as many tiles as an element has bytes. The bits between the tile number and bit 3 have to be zero.
    /// </summary>
    private static bool TryGetTile(uint instruction, Arm64ArrangementSpecifier arrangement, out Arm64Operand tile)
    {
        var numberBits = arrangement - Arm64ArrangementSpecifier.B;
        tile = Arm64SmeOperands.FromTile(instruction.GetBits(0, numberBits), arrangement);
        return instruction.GetBits(numberBits, 3 - numberBits) == 0;
    }

    private static Arm64Instruction Create(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier tileArrangement, Arm64ArrangementSpecifier sourceArrangement)
    {
        if (!TryGetTile(instruction, tileArrangement, out var tile))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = tile,
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Merging),
            Op2 = Arm64Operand.FromPredicate(instruction.GetPredicate(13, 3), Arm64PredicateMode.Merging),
            Op3 = Arm64Operand.FromRegister(instruction.GetZ(5), sourceArrangement),
            Op4 = Arm64Operand.FromRegister(instruction.GetZ(16), sourceArrangement),
        };
    }

    private static Arm64Instruction CreateQuarterTile(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier tileArrangement, Arm64ArrangementSpecifier sourceArrangement)
    {
        //Bit 15 is only part of the opcode when the tile isn't one of doublewords
        var zeroBits = tileArrangement == Arm64ArrangementSpecifier.D ? 0x0001FC20u : 0x00017C20u;
        if ((instruction & zeroBits) != 0 || !TryGetTile(instruction, tileArrangement, out var tile))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
            Op0 = tile,
            Op1 = CreateQuarterTileSource(instruction.GetBits(6, 3) << 1, instruction.TestBit(9), sourceArrangement),
            Op2 = CreateQuarterTileSource(16 + (instruction.GetBits(17, 3) << 1), instruction.TestBit(20), sourceArrangement),
        };
    }

    /// <summary>
    /// A vector with an even number or a pair that starts with one. The first source is in the lower half of the registers, the second in the upper one.
    /// </summary>
    private static Arm64Operand CreateQuarterTileSource(uint register, bool isPair, Arm64ArrangementSpecifier arrangement) => isPair
        ? Arm64Operand.FromRegisterList(Arm64Register.Z0 + (int)register, 2, arrangement)
        : Arm64Operand.FromRegister(Arm64Register.Z0 + (int)register, arrangement);
}
