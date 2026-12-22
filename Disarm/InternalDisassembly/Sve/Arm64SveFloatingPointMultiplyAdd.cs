namespace Disarm.InternalDisassembly;

internal static partial class Arm64SveFloatingPoint
{
    private static Arm64Instruction PredicatedMultiplyAdd(uint instruction)
    {
        var opcode = instruction.GetBits(13, 3);
        var mnemonic = IsBrainFloat(instruction)
            ? opcode switch
            {
                0b000 => Arm64Mnemonic.BFMLA,
                0b001 => Arm64Mnemonic.BFMLS,
                _ => Arm64Mnemonic.INVALID,
            }
            : opcode switch
            {
                0b000 => Arm64Mnemonic.FMLA,
                0b001 => Arm64Mnemonic.FMLS,
                0b010 => Arm64Mnemonic.FNMLA,
                0b011 => Arm64Mnemonic.FNMLS,
                0b100 => Arm64Mnemonic.FMAD,
                0b101 => Arm64Mnemonic.FMSB,
                0b110 => Arm64Mnemonic.FNMAD,
                _ => Arm64Mnemonic.FNMSB,
            };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //FMLA and the like overwrite the addend and FMAD and the like a factor, but the encoding has the other two operands in written order in both
        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Merging),
            Op2 = GetVector(instruction, 5, arrangement),
            Op3 = GetVector(instruction, 16, arrangement),
        };
    }

    private static Arm64Instruction ComplexMultiplyAdd(uint instruction)
    {
        if (IsBrainFloat(instruction))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = Arm64Mnemonic.FCMLA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Merging),
            Op2 = GetVector(instruction, 5, arrangement),
            Op3 = GetVector(instruction, 16, arrangement),
            Op4 = Arm64Operand.FromImmediate(instruction.GetBits(13, 2) * 90),
        };
    }

    private static Arm64Instruction UnpredicatedMultiplyAdd(uint instruction)
    {
        var isLong = instruction.TestBit(23);
        var opcode = instruction.GetBits(10, 6);

        switch (opcode >> 2)
        {
            case 0b0000:
                return MultiplyAddByElement(instruction);
            case 0b0001:
                return ComplexMultiplyAddByElement(instruction);
            case 0b0010:
                return opcode == 0b001001 ? Clamp(instruction) : MultiplyByElement(instruction);
            case 0b0100 or 0b0110 when isLong:
                return LongMultiplyAdd(instruction, GetHalfwordElement(instruction, instruction.GetBits(19, 2) << 1 | instruction.GetBits(11, 1)));
            case 0b1000 or 0b1010 when isLong && !instruction.TestBit(11):
                return LongMultiplyAdd(instruction, GetVector(instruction, 16, Arm64ArrangementSpecifier.H));
        }

        return opcode switch
        {
            0b010000 => DotProduct(instruction, Arm64SveUtils.ToDotProductGroup(GetHalfwordElement(instruction, instruction.GetBits(19, 2)), Arm64ArrangementSpecifier.S)),
            0b100000 when !isLong => DotProduct(instruction, GetVector(instruction, 16, Arm64ArrangementSpecifier.H)),
            0b111001 => MatrixMultiplyAdd(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction MultiplyAddByElement(uint instruction)
    {
        var isSubtraction = instruction.TestBit(10);
        if (!instruction.TestBit(11))
            return ByElement(instruction, isSubtraction ? Arm64Mnemonic.FMLS : Arm64Mnemonic.FMLA);

        if (instruction.TestBit(23))
            return Arm64Instruction.Undefined;

        return ByElement(instruction, isSubtraction ? Arm64Mnemonic.BFMLS : Arm64Mnemonic.BFMLA);
    }

    private static Arm64Instruction MultiplyByElement(uint instruction)
    {
        if (instruction.TestBit(10))
            return Arm64Instruction.Undefined;

        if (!instruction.TestBit(11))
            return ByElement(instruction, Arm64Mnemonic.FMUL);

        return instruction.TestBit(23) ? Arm64Instruction.Undefined : ByElement(instruction, Arm64Mnemonic.BFMUL);
    }

    private static Arm64Instruction ByElement(uint instruction, Arm64Mnemonic mnemonic)
    {
        //Halfwords have an index of three bits, and bit 22 is the highest one
        var arrangement = instruction.TestBit(23) ? GetArrangement(instruction) : Arm64ArrangementSpecifier.H;
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = arrangement switch
            {
                Arm64ArrangementSpecifier.H => GetHalfwordElement(instruction, instruction.GetBits(22, 1) << 2 | instruction.GetBits(19, 2)),
                Arm64ArrangementSpecifier.S => GetElement(instruction, 3, arrangement, instruction.GetBits(19, 2)),
                _ => GetElement(instruction, 4, arrangement, instruction.GetBits(20, 1)),
            },
        };
    }

    private static Arm64Instruction ComplexMultiplyAddByElement(uint instruction)
    {
        if (!instruction.TestBit(23))
            return Arm64Instruction.Undefined;

        //The index counts pairs of elements, so the arrangements are one size smaller than the size field says
        var isSingle = instruction.TestBit(22);
        var arrangement = isSingle ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.H;
        return new()
        {
            Mnemonic = Arm64Mnemonic.FCMLA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = isSingle
                ? GetElement(instruction, 4, arrangement, instruction.GetBits(20, 1))
                : GetHalfwordElement(instruction, instruction.GetBits(19, 2)),
            Op3 = Arm64Operand.FromImmediate(instruction.GetBits(10, 2) * 90),
        };
    }

    private static Arm64Operand GetHalfwordElement(uint instruction, uint index) => GetElement(instruction, 3, Arm64ArrangementSpecifier.H, index);

    /// <summary>
    /// An element of the register at bit 16, whose number is shortened to make room for the index.
    /// </summary>
    private static Arm64Operand GetElement(uint instruction, int registerBitCount, Arm64ArrangementSpecifier arrangement, uint index) =>
        Arm64Operand.FromElement(Arm64Register.Z0 + (int)instruction.GetBits(16, registerBitCount), arrangement, (int)index);

    private static Arm64Instruction Clamp(uint instruction)
    {
        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = IsBrainFloat(instruction) ? Arm64Mnemonic.BFCLAMP : Arm64Mnemonic.FCLAMP,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = GetVector(instruction, 16, arrangement),
        };
    }

    /// <summary>
    /// Multiplies the even (B) or odd (T) halfword elements and adds to or subtracts from words.
    /// </summary>
    private static Arm64Instruction LongMultiplyAdd(uint instruction, in Arm64Operand multiplier)
    {
        var isBrainFloat = instruction.TestBit(22);
        var isTop = instruction.TestBit(10);
        var mnemonic = instruction.TestBit(13)
            ? isTop
                ? isBrainFloat ? Arm64Mnemonic.BFMLSLT : Arm64Mnemonic.FMLSLT
                : isBrainFloat ? Arm64Mnemonic.BFMLSLB : Arm64Mnemonic.FMLSLB
            : isTop
                ? isBrainFloat ? Arm64Mnemonic.BFMLALT : Arm64Mnemonic.FMLALT
                : isBrainFloat ? Arm64Mnemonic.BFMLALB : Arm64Mnemonic.FMLALB;

        return HalfwordsToWords(instruction, mnemonic, multiplier);
    }

    private static Arm64Instruction DotProduct(uint instruction, in Arm64Operand multiplier) =>
        HalfwordsToWords(instruction, instruction.TestBit(22) ? Arm64Mnemonic.BFDOT : Arm64Mnemonic.FDOT, multiplier);

    private static Arm64Instruction HalfwordsToWords(uint instruction, Arm64Mnemonic mnemonic, in Arm64Operand multiplier) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetVector(instruction, 0, Arm64ArrangementSpecifier.S),
        Op1 = GetVector(instruction, 5, Arm64ArrangementSpecifier.H),
        Op2 = multiplier,
    };

    private static Arm64Instruction MatrixMultiplyAdd(uint instruction)
    {
        switch (instruction.GetBits(22, 2))
        {
            case 0b00:
                return Arm64Instruction.Undefined;
            case 0b01:
                return HalfwordsToWords(instruction, Arm64Mnemonic.BFMMLA, GetVector(instruction, 16, Arm64ArrangementSpecifier.H));
        }

        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = Arm64Mnemonic.FMMLA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = GetVector(instruction, 16, arrangement),
        };
    }
}
