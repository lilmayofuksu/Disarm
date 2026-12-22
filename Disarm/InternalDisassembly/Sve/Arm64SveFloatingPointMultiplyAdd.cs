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
            case 0b0100:
                return DotProductByElement(instruction);
            case 0b0101 when !instruction.TestBit(22):
                return ByteLongMultiplyAdd(instruction, isLong, GetByteElement(instruction));
            case 0b1100:
                return ByteLongLongMultiplyAdd(instruction, instruction.GetBits(22, 2), GetByteElement(instruction));
        }

        return opcode switch
        {
            0b100000 or 0b100001 or 0b101000 or 0b101001 when isLong => LongMultiplyAdd(instruction, GetVector(instruction, 16, Arm64ArrangementSpecifier.H)),
            0b100000 or 0b100001 => DotProductOfVectors(instruction),
            0b100010 or 0b100110 or 0b101010 or 0b101110 when !instruction.TestBit(22) => ByteMultiplyAddOfVectors(instruction),
            0b111000 or 0b111001 => MatrixMultiplyAdd(instruction),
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

    private static Arm64Operand GetByteElement(uint instruction) =>
        GetElement(instruction, 3, Arm64ArrangementSpecifier.B, instruction.GetBits(19, 2) << 2 | instruction.GetBits(10, 2));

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

        return MultiplyAdd(instruction, mnemonic, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H, multiplier);
    }

    private static Arm64Instruction ByteMultiplyAddOfVectors(uint instruction)
    {
        var multiplier = GetVector(instruction, 16, Arm64ArrangementSpecifier.B);
        var opcode = instruction.GetBits(12, 2);
        if (!instruction.TestBit(23))
            return ByteLongLongMultiplyAdd(instruction, opcode, multiplier);

        return opcode.TestBit(1) ? Arm64Instruction.Undefined : ByteLongMultiplyAdd(instruction, opcode.TestBit(0), multiplier);
    }

    /// <summary>
    /// Multiplies the first (B) or second (T) byte of every halfword and adds to that halfword.
    /// </summary>
    private static Arm64Instruction ByteLongMultiplyAdd(uint instruction, bool isTop, in Arm64Operand multiplier) =>
        MultiplyAdd(instruction, isTop ? Arm64Mnemonic.FMLALT : Arm64Mnemonic.FMLALB, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B, multiplier);

    /// <summary>
    /// Multiplies one byte of every word, the first (BB) up to the last (TT), and adds to that word.
    /// </summary>
    private static Arm64Instruction ByteLongLongMultiplyAdd(uint instruction, uint position, in Arm64Operand multiplier)
    {
        var mnemonic = position switch
        {
            0b00 => Arm64Mnemonic.FMLALLBB,
            0b01 => Arm64Mnemonic.FMLALLBT,
            0b10 => Arm64Mnemonic.FMLALLTB,
            _ => Arm64Mnemonic.FMLALLTT,
        };

        return MultiplyAdd(instruction, mnemonic, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B, multiplier);
    }

    private static Arm64Instruction DotProductByElement(uint instruction)
    {
        var isFromBytes = instruction.TestBit(10);
        var index = instruction.GetBits(19, 2);

        //There are twice as many groups of two bytes as of four, so the index has a third bit
        if (isFromBytes && !instruction.TestBit(22))
            return ByteDotProduct(instruction, GetGroup(instruction, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.H, index << 1 | instruction.GetBits(11, 1)));

        if (instruction.TestBit(11))
            return Arm64Instruction.Undefined;

        return isFromBytes
            ? ByteDotProduct(instruction, GetGroup(instruction, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.S, index))
            : HalfwordDotProduct(instruction, GetGroup(instruction, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S, index));
    }

    private static Arm64Operand GetGroup(uint instruction, Arm64ArrangementSpecifier source, Arm64ArrangementSpecifier destination, uint index) =>
        Arm64SveUtils.ToDotProductGroup(GetElement(instruction, 3, source, index), destination);

    private static Arm64Instruction DotProductOfVectors(uint instruction) => instruction.TestBit(10)
        ? ByteDotProduct(instruction, GetVector(instruction, 16, Arm64ArrangementSpecifier.B))
        : HalfwordDotProduct(instruction, GetVector(instruction, 16, Arm64ArrangementSpecifier.H));

    private static Arm64Instruction HalfwordDotProduct(uint instruction, in Arm64Operand multiplier) =>
        MultiplyAdd(instruction, instruction.TestBit(22) ? Arm64Mnemonic.BFDOT : Arm64Mnemonic.FDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H, multiplier);

    private static Arm64Instruction ByteDotProduct(uint instruction, in Arm64Operand multiplier) =>
        MultiplyAdd(instruction, Arm64Mnemonic.FDOT, instruction.TestBit(22) ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B, multiplier);

    private static Arm64Instruction MatrixMultiplyAdd(uint instruction) => (instruction.GetBits(22, 2) << 1 | instruction.GetBits(10, 1)) switch
    {
        0b000 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b001 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b010 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B),
        0b011 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.BFMMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b100 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.H),
        0b101 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
        0b110 => MatrixMultiplyAdd(instruction, Arm64Mnemonic.BFMMLA, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.H),
        _ => MatrixMultiplyAdd(instruction, Arm64Mnemonic.FMMLA, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D),
    };

    private static Arm64Instruction MatrixMultiplyAdd(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source) =>
        MultiplyAdd(instruction, mnemonic, destination, source, GetVector(instruction, 16, source));

    /// <summary>
    /// Zda, Zn, Zm or an element of it
    /// </summary>
    private static Arm64Instruction MultiplyAdd(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source, in Arm64Operand multiplier) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetVector(instruction, 0, destination),
        Op1 = GetVector(instruction, 5, source),
        Op2 = multiplier,
    };
}
