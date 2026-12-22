namespace Disarm.InternalDisassembly;

/// <summary>
/// The SVE instructions of <see cref="Arm64SvePredicate"/> that compare vectors or scalars.
/// </summary>
internal static class Arm64SvePredicateCompares
{
    //Indexed by bits 15 to 13, followed by bit 4
    private static readonly Arm64Mnemonic[] VectorCompareMnemonics =
    {
        Arm64Mnemonic.CMPHS, Arm64Mnemonic.CMPHI, Arm64Mnemonic.CMPEQ, Arm64Mnemonic.CMPNE,
        Arm64Mnemonic.CMPGE, Arm64Mnemonic.CMPGT, Arm64Mnemonic.CMPLT, Arm64Mnemonic.CMPLE,
        Arm64Mnemonic.CMPGE, Arm64Mnemonic.CMPGT, Arm64Mnemonic.CMPEQ, Arm64Mnemonic.CMPNE,
        Arm64Mnemonic.CMPHS, Arm64Mnemonic.CMPHI, Arm64Mnemonic.CMPLO, Arm64Mnemonic.CMPLS,
    };

    //Indexed by lt:ne
    private static readonly Arm64Mnemonic[] UnsignedImmediateCompareMnemonics =
    {
        Arm64Mnemonic.CMPHS, Arm64Mnemonic.CMPHI, Arm64Mnemonic.CMPLO, Arm64Mnemonic.CMPLS,
    };

    //Indexed by op:o2:ne
    private static readonly Arm64Mnemonic[] SignedImmediateCompareMnemonics =
    {
        Arm64Mnemonic.CMPGE, Arm64Mnemonic.CMPGT, Arm64Mnemonic.CMPLT, Arm64Mnemonic.CMPLE,
        Arm64Mnemonic.CMPEQ, Arm64Mnemonic.CMPNE, Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
    };

    //Indexed by U:lt:eq
    private static readonly Arm64Mnemonic[] WhileMnemonics =
    {
        Arm64Mnemonic.WHILEGE, Arm64Mnemonic.WHILEGT, Arm64Mnemonic.WHILELT, Arm64Mnemonic.WHILELE,
        Arm64Mnemonic.WHILEHS, Arm64Mnemonic.WHILEHI, Arm64Mnemonic.WHILELO, Arm64Mnemonic.WHILELS,
    };

    public static Arm64Instruction DisassembleUnsignedAndVectorCompare(uint instruction)
    {
        var size = instruction.GetBits(22, 2);

        if (instruction.TestBit(21))
        {
            var immediateMnemonic = UnsignedImmediateCompareMnemonics[instruction.GetBits(13, 1) << 1 | instruction.GetBits(4, 1)];
            return CreateVectorCompare(instruction, immediateMnemonic, Arm64Operand.FromImmediate(instruction.GetBits(14, 7)));
        }

        var operation = instruction.GetBits(13, 3);
        var hasWideElements = operation is not (0b000 or 0b100 or 0b101);
        if (hasWideElements && size == 0b11)
            return Arm64Instruction.Undefined;

        var arrangement = hasWideElements ? Arm64ArrangementSpecifier.D : Arm64SveUtils.ToArrangement(size);
        return CreateVectorCompare(instruction, VectorCompareMnemonics[operation << 1 | instruction.GetBits(4, 1)], Arm64Operand.FromRegister(instruction.GetZ(16), arrangement));
    }

    public static Arm64Instruction DisassembleSignedImmediateCompare(uint instruction)
    {
        var mnemonic = SignedImmediateCompareMnemonics[instruction.GetBits(15, 1) << 2 | instruction.GetBits(13, 1) << 1 | instruction.GetBits(4, 1)];
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return CreateVectorCompare(instruction, mnemonic, Arm64Operand.FromImmediate(instruction.GetSignedBits(16, 5)));
    }

    /// <summary>
    /// WHILE to a single predicate, WHILERW, WHILEWR and CTERM
    /// </summary>
    public static Arm64Instruction DisassembleScalarCompare(uint instruction)
    {
        if (!instruction.TestBit(13))
        {
            var is64Bit = instruction.TestBit(12);
            return new()
            {
                Mnemonic = WhileMnemonics[instruction.GetBits(10, 2) << 1 | instruction.GetBits(4, 1)],
                MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                Op0 = GetSizedPredicate(instruction),
                Op1 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(5) : instruction.GetW(5)),
                Op2 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(16) : instruction.GetW(16)),
            };
        }

        switch (instruction.GetBits(10, 3))
        {
            case 0b000 when instruction.TestBit(23) && instruction.GetBits(0, 4) == 0:
            {
                var is64Bit = instruction.TestBit(22);
                return new()
                {
                    Mnemonic = instruction.TestBit(4) ? Arm64Mnemonic.CTERMNE : Arm64Mnemonic.CTERMEQ,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(5) : instruction.GetW(5)),
                    Op1 = Arm64Operand.FromRegister(is64Bit ? instruction.GetX(16) : instruction.GetW(16)),
                };
            }

            case 0b100:
                return new()
                {
                    Mnemonic = instruction.TestBit(4) ? Arm64Mnemonic.WHILERW : Arm64Mnemonic.WHILEWR,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetSizedPredicate(instruction),
                    Op1 = Arm64Operand.FromRegister(instruction.GetX(5)),
                    Op2 = Arm64Operand.FromRegister(instruction.GetX(16)),
                };

            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// WHILE to a pair of predicates or a predicate-as-counter
    /// </summary>
    public static Arm64Instruction DisassembleScalarCompareToPairOrCounter(uint instruction)
    {
        var arrangement = Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2));
        var writesPair = instruction.TestBit(12);

        //The bit that includes equality moves to make room for the shorter register number
        var includesEquality = instruction.GetBits(writesPair ? 0 : 3, 1);

        var result = new Arm64Instruction
        {
            Mnemonic = WhileMnemonics[instruction.GetBits(10, 2) << 1 | includesEquality],
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = writesPair
                ? Arm64Operand.FromRegisterList(Arm64Register.P0 + (int)(instruction.GetBits(1, 3) << 1), 2, arrangement)
                : Arm64Operand.FromRegister(Arm64SvePredicate.GetHighPredicateAsCounter(instruction, 0), arrangement),
            Op1 = Arm64Operand.FromRegister(instruction.GetX(5)),
            Op2 = Arm64Operand.FromRegister(instruction.GetX(16)),
        };

        if (!writesPair)
            result.Op3 = Arm64SvePredicate.GetVectorLengthMultiplier(instruction, 13);

        return result;
    }

    private static Arm64Instruction CreateVectorCompare(uint instruction, Arm64Mnemonic mnemonic, Arm64Operand secondOperand) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetSizedPredicate(instruction),
        Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.Zeroing),
        Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2))),
        Op3 = secondOperand,
    };

    private static Arm64Operand GetSizedPredicate(uint instruction) =>
        Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2)));
}
