namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE floating-point instructions (top bytes 0x64 and 0x65).
/// </summary>
internal static partial class Arm64SveFloatingPoint
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var hasThirdVector = instruction.TestBit(21);

        if (instruction.TestBit(24))
            return hasThirdVector ? PredicatedMultiplyAdd(instruction) : Arithmetic(instruction);

        return hasThirdVector ? UnpredicatedMultiplyAdd(instruction) : ComplexAndPairwise(instruction);
    }

    //None of these have a preferred alias
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }

    /// <summary>
    /// The arrangement for the size field at bit 22. Elements can't be bytes, so where size 0 is allocated it stands for BF16.
    /// </summary>
    private static Arm64ArrangementSpecifier GetArrangement(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        return size == 0 ? Arm64ArrangementSpecifier.H : Arm64SveUtils.ToArrangement(size);
    }

    private static bool IsBrainFloat(uint instruction) => instruction.GetBits(22, 2) == 0;

    private static Arm64Operand GetVector(uint instruction, int lowestBit, Arm64ArrangementSpecifier arrangement) =>
        Arm64Operand.FromRegister(instruction.GetZ(lowestBit), arrangement);

    private static Arm64Operand GetGoverningPredicate(uint instruction, Arm64PredicateMode mode) =>
        Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), mode);

    private static Arm64Instruction Arithmetic(uint instruction)
    {
        switch (instruction.GetBits(13, 3))
        {
            case 0b000:
                return UnpredicatedArithmetic(instruction);
            case 0b001:
                return instruction.GetBits(19, 2) switch
                {
                    0b00 => Reduction(instruction),
                    0b01 => Estimate(instruction),
                    0b10 => CompareWithZero(instruction),
                    _ => OrderedReduction(instruction),
                };
            case 0b100:
                return instruction.GetBits(19, 2) switch
                {
                    0b10 => TrigonometricMultiplyAdd(instruction),
                    0b11 => ArithmeticWithImmediate(instruction),
                    _ => PredicatedArithmetic(instruction),
                };
            case 0b101:
                return RoundingAndConversion(instruction);
            default:
                return CompareVectors(instruction);
        }
    }

    private static Arm64Instruction UnpredicatedArithmetic(uint instruction)
    {
        var opcode = instruction.GetBits(10, 3);
        var mnemonic = IsBrainFloat(instruction)
            ? opcode switch
            {
                0b000 => Arm64Mnemonic.BFADD,
                0b001 => Arm64Mnemonic.BFSUB,
                0b010 => Arm64Mnemonic.BFMUL,
                _ => Arm64Mnemonic.INVALID,
            }
            : opcode switch
            {
                0b000 => Arm64Mnemonic.FADD,
                0b001 => Arm64Mnemonic.FSUB,
                0b010 => Arm64Mnemonic.FMUL,
                0b011 => Arm64Mnemonic.FTSMUL,
                0b110 => Arm64Mnemonic.FRECPS,
                0b111 => Arm64Mnemonic.FRSQRTS,
                _ => Arm64Mnemonic.INVALID,
            };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
            Op2 = GetVector(instruction, 16, arrangement),
        };
    }

    private static Arm64Instruction PredicatedArithmetic(uint instruction)
    {
        var opcode = instruction.GetBits(16, 4);
        var mnemonic = IsBrainFloat(instruction)
            ? opcode switch
            {
                0b0000 => Arm64Mnemonic.BFADD,
                0b0001 => Arm64Mnemonic.BFSUB,
                0b0010 => Arm64Mnemonic.BFMUL,
                0b0100 => Arm64Mnemonic.BFMAXNM,
                0b0101 => Arm64Mnemonic.BFMINNM,
                0b0110 => Arm64Mnemonic.BFMAX,
                0b0111 => Arm64Mnemonic.BFMIN,
                _ => Arm64Mnemonic.INVALID,
            }
            : opcode switch
            {
                0b0000 => Arm64Mnemonic.FADD,
                0b0001 => Arm64Mnemonic.FSUB,
                0b0010 => Arm64Mnemonic.FMUL,
                0b0011 => Arm64Mnemonic.FSUBR,
                0b0100 => Arm64Mnemonic.FMAXNM,
                0b0101 => Arm64Mnemonic.FMINNM,
                0b0110 => Arm64Mnemonic.FMAX,
                0b0111 => Arm64Mnemonic.FMIN,
                0b1000 => Arm64Mnemonic.FABD,
                0b1001 => Arm64Mnemonic.FSCALE,
                0b1010 => Arm64Mnemonic.FMULX,
                0b1100 => Arm64Mnemonic.FDIVR,
                0b1101 => Arm64Mnemonic.FDIV,
                _ => Arm64Mnemonic.INVALID,
            };

        return DestructiveBinary(instruction, mnemonic);
    }

    /// <summary>
    /// Zdn, Pg/M, Zdn, Zm
    /// </summary>
    private static Arm64Instruction DestructiveBinary(uint instruction, Arm64Mnemonic mnemonic)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        var destination = GetVector(instruction, 0, arrangement);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = destination,
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Merging),
            Op2 = destination,
            Op3 = GetVector(instruction, 5, arrangement),
        };
    }

    private static Arm64Instruction ArithmeticWithImmediate(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.GetBits(6, 4) != 0)
            return Arm64Instruction.Undefined;

        var opcode = instruction.GetBits(16, 3);
        var mnemonic = opcode switch
        {
            0b000 => Arm64Mnemonic.FADD,
            0b001 => Arm64Mnemonic.FSUB,
            0b010 => Arm64Mnemonic.FMUL,
            0b011 => Arm64Mnemonic.FSUBR,
            0b100 => Arm64Mnemonic.FMAXNM,
            0b101 => Arm64Mnemonic.FMINNM,
            0b110 => Arm64Mnemonic.FMAX,
            _ => Arm64Mnemonic.FMIN,
        };

        //A single bit chooses between two constants, which depend on the operation
        var isSecondConstant = instruction.TestBit(5);
        var immediate = opcode switch
        {
            0b010 => isSecondConstant ? 2.0 : 0.5,
            >= 0b100 => isSecondConstant ? 1.0 : 0.0,
            _ => isSecondConstant ? 1.0 : 0.5,
        };

        var destination = GetVector(instruction, 0, GetArrangement(instruction));
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = destination,
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Merging),
            Op2 = destination,
            Op3 = Arm64Operand.FromFloatingPointImmediate(immediate),
        };
    }

    private static Arm64Instruction TrigonometricMultiplyAdd(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.GetBits(10, 3) != 0)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        var destination = GetVector(instruction, 0, arrangement);
        return new()
        {
            Mnemonic = Arm64Mnemonic.FTMAD,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = destination,
            Op1 = destination,
            Op2 = GetVector(instruction, 5, arrangement),
            Op3 = Arm64Operand.FromImmediate(instruction.GetBits(16, 3)),
        };
    }

    private static Arm64Instruction Estimate(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.GetBits(10, 3) != 0b100)
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b110 => Arm64Mnemonic.FRECPE,
            0b111 => Arm64Mnemonic.FRSQRTE,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, arrangement),
            Op1 = GetVector(instruction, 5, arrangement),
        };
    }

    private static Arm64Instruction CompareVectors(uint instruction)
    {
        if (IsBrainFloat(instruction))
            return Arm64Instruction.Undefined;

        var isSecondOfPair = instruction.TestBit(4);
        var mnemonic = instruction.GetBits(13, 3) switch
        {
            0b010 => isSecondOfPair ? Arm64Mnemonic.FCMGT : Arm64Mnemonic.FCMGE,
            0b011 => isSecondOfPair ? Arm64Mnemonic.FCMNE : Arm64Mnemonic.FCMEQ,
            0b110 => isSecondOfPair ? Arm64Mnemonic.FACGE : Arm64Mnemonic.FCMUO,
            0b111 when isSecondOfPair => Arm64Mnemonic.FACGT,
            _ => Arm64Mnemonic.INVALID,
        };

        return Compare(instruction, mnemonic, GetVector(instruction, 16, GetArrangement(instruction)));
    }

    private static Arm64Instruction CompareWithZero(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.TestBit(18))
            return Arm64Instruction.Undefined;

        var isSecondOfPair = instruction.TestBit(4);
        var mnemonic = instruction.GetBits(16, 2) switch
        {
            0b00 => isSecondOfPair ? Arm64Mnemonic.FCMGT : Arm64Mnemonic.FCMGE,
            0b01 => isSecondOfPair ? Arm64Mnemonic.FCMLE : Arm64Mnemonic.FCMLT,
            0b10 when !isSecondOfPair => Arm64Mnemonic.FCMEQ,
            0b11 when !isSecondOfPair => Arm64Mnemonic.FCMNE,
            _ => Arm64Mnemonic.INVALID,
        };

        return Compare(instruction, mnemonic, Arm64Operand.FromFloatingPointImmediate(0.0));
    }

    private static Arm64Instruction Compare(uint instruction, Arm64Mnemonic mnemonic, in Arm64Operand comparand)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), arrangement),
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Zeroing),
            Op2 = GetVector(instruction, 5, arrangement),
            Op3 = comparand,
        };
    }

    private static Arm64Instruction Reduction(uint instruction)
    {
        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.FADDV,
            0b100 => Arm64Mnemonic.FMAXNMV,
            0b101 => Arm64Mnemonic.FMINNMV,
            0b110 => Arm64Mnemonic.FMAXV,
            0b111 => Arm64Mnemonic.FMINV,
            _ => Arm64Mnemonic.INVALID,
        };

        if (IsBrainFloat(instruction) || mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetScalarDestination(instruction),
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.None),
            Op2 = GetVector(instruction, 5, GetArrangement(instruction)),
        };
    }

    private static Arm64Instruction OrderedReduction(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.GetBits(16, 3) != 0)
            return Arm64Instruction.Undefined;

        var destination = GetScalarDestination(instruction);
        return new()
        {
            Mnemonic = Arm64Mnemonic.FADDA,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = destination,
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.None),
            Op2 = destination,
            Op3 = GetVector(instruction, 5, GetArrangement(instruction)),
        };
    }

    private static Arm64Operand GetScalarDestination(uint instruction) =>
        Arm64Operand.FromRegister(Arm64SveUtils.ToScalarRegister(instruction.GetBits(0, 5), instruction.GetBits(22, 2)));

    private static Arm64Instruction ComplexAndPairwise(uint instruction)
    {
        if (!instruction.TestBit(15))
            return ComplexMultiplyAdd(instruction);

        var isPairwiseGroup = instruction.GetBits(19, 2) == 0b10;
        return instruction.GetBits(13, 2) switch
        {
            0b00 when isPairwiseGroup => PairwiseArithmetic(instruction),
            0b00 when instruction.GetBits(17, 4) == 0 => ComplexAdd(instruction),
            0b01 when isPairwiseGroup => QuadwordReduction(instruction),
            0b01 when instruction.GetBits(18, 3) == 0b010 => OddElementConversion(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction ComplexAdd(uint instruction)
    {
        if (IsBrainFloat(instruction))
            return Arm64Instruction.Undefined;

        var result = DestructiveBinary(instruction, Arm64Mnemonic.FCADD);
        result.Op4 = Arm64Operand.FromImmediate(instruction.TestBit(16) ? 270 : 90);
        return result;
    }

    private static Arm64Instruction PairwiseArithmetic(uint instruction)
    {
        if (IsBrainFloat(instruction))
            return Arm64Instruction.Undefined;

        return DestructiveBinary(instruction, instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.FADDP,
            0b100 => Arm64Mnemonic.FMAXNMP,
            0b101 => Arm64Mnemonic.FMINNMP,
            0b110 => Arm64Mnemonic.FMAXP,
            0b111 => Arm64Mnemonic.FMINP,
            _ => Arm64Mnemonic.INVALID,
        });
    }

    /// <summary>
    /// Reduces each element position across all 128-bit segments, into an Advanced SIMD register.
    /// </summary>
    private static Arm64Instruction QuadwordReduction(uint instruction)
    {
        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.FADDQV,
            0b100 => Arm64Mnemonic.FMAXNMQV,
            0b101 => Arm64Mnemonic.FMINNMQV,
            0b110 => Arm64Mnemonic.FMAXQV,
            0b111 => Arm64Mnemonic.FMINQV,
            _ => Arm64Mnemonic.INVALID,
        };

        if (IsBrainFloat(instruction) || mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var destinationArrangement = instruction.GetBits(22, 2) switch
        {
            0b01 => Arm64ArrangementSpecifier.EightH,
            0b10 => Arm64ArrangementSpecifier.FourS,
            _ => Arm64ArrangementSpecifier.TwoD,
        };

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(Arm64Register.V0 + (int)instruction.GetBits(0, 5), destinationArrangement),
            Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.None),
            Op2 = GetVector(instruction, 5, GetArrangement(instruction)),
        };
    }
}
