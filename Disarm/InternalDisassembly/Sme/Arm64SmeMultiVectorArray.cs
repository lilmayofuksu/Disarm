namespace Disarm.InternalDisassembly;

/// <summary>
/// The SME2 instructions that accumulate into ZA array vectors: one of them, two or four consecutive ones for each vector
/// (widening instructions), and one of those for each vector of a group (VGx2 and VGx4).
/// </summary>
internal static class Arm64SmeMultiVectorArray
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (!instruction.TestBit(21))
            return instruction.TestBit(20) ? DisassembleGroupByElement(instruction) : DisassembleVectorByElement(instruction);

        if (!instruction.TestBit(23))
            return DisassembleByVector(instruction);

        return instruction.GetBits(10, 3) == 0b111 ? DisassembleAccumulation(instruction) : DisassembleGroupByGroup(instruction);
    }

    /// <summary>
    /// What an instruction does and the elements it does it with.
    /// </summary>
    private readonly struct ArrayOperation
    {
        public readonly Arm64Mnemonic Mnemonic;
        public readonly Arm64ArrangementSpecifier ArrayArrangement;
        public readonly Arm64ArrangementSpecifier VectorArrangement;

        /// <summary>
        /// The number of ZA array vectors that the results for one vector take: 2 or 4 when they're that many times wider.
        /// </summary>
        public readonly int SliceCount;

        public ArrayOperation(Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier arrayArrangement, Arm64ArrangementSpecifier vectorArrangement, int sliceCount = 1)
        {
            Mnemonic = mnemonic;
            ArrayArrangement = arrayArrangement;
            VectorArrangement = vectorArrangement;
            SliceCount = sliceCount;
        }

        public bool IsUndefined => Mnemonic == Arm64Mnemonic.INVALID;
    }

    //The operations on 8-bit floating-point numbers. Their format is in FPMR.
    private static readonly ArrayOperation EightBitLongMultiply = new(Arm64Mnemonic.FMLAL, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B, 2);
    private static readonly ArrayOperation EightBitQuadrupleLongMultiply = new(Arm64Mnemonic.FMLALL, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B, 4);
    private static readonly ArrayOperation EightBitDotProductOfTwo = new(Arm64Mnemonic.FDOT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B);
    private static readonly ArrayOperation EightBitDotProductOfFour = new(Arm64Mnemonic.FDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B);

    /// <summary>
    /// One vector times an element of another.
    /// </summary>
    private static Arm64Instruction DisassembleVectorByElement(uint instruction)
    {
        ArrayOperation operation;
        uint index;
        switch (instruction.GetBits(22, 2) << 1 | instruction.GetBits(12, 1))
        {
            case 0b000 or 0b001:
                operation = GetQuadrupleLongMultiply(instruction.GetBits(2, 3), false);
                index = instruction.GetBits(15, 1) << 3 | instruction.GetBits(10, 3);
                break;
            case 0b010 or 0b011 when instruction.GetBits(2, 3) == 0:
                operation = EightBitQuadrupleLongMultiply;
                index = instruction.GetBits(15, 1) << 3 | instruction.GetBits(10, 3);
                break;
            case 0b110 when !instruction.TestBit(4):
                operation = EightBitLongMultiply;
                index = instruction.GetBits(15, 1) << 3 | instruction.GetBits(10, 2) << 1 | instruction.GetBits(3, 1);
                break;
            case 0b100 when !instruction.TestBit(2):
                operation = GetQuadrupleLongMultiply(instruction.GetBits(2, 3), true);
                index = instruction.GetBits(15, 1) << 2 | instruction.GetBits(10, 2);
                break;
            case 0b101 or 0b111:
                operation = GetLongMultiply(instruction.GetBits(3, 2), instruction.TestBit(22));
                index = instruction.GetBits(15, 1) << 2 | instruction.GetBits(10, 2);
                break;
            default:
                return Arm64Instruction.Undefined;
        }

        if (operation.IsUndefined)
            return Arm64Instruction.Undefined;

        return Create(
            operation,
            CreateSlice(instruction, operation, 0),
            Arm64Operand.FromRegister(instruction.GetZ(5), operation.VectorArrangement),
            CreateElement(instruction, operation, index));
    }

    /// <summary>
    /// A group of vectors times an element of another vector.
    /// </summary>
    private static Arm64Instruction DisassembleGroupByElement(uint instruction)
    {
        //Whichever of the bits below the group's register number aren't an opcode or the slice are the low bits of the element's index
        var count = instruction.TestBit(15) ? 4 : 2;
        var vectorGroupSize = count;
        var opcode = instruction.GetBits(3, 3);
        var index = instruction.GetBits(10, 2);

        //The number of the first of 4 vectors takes one bit less, which is a fourth opcode bit instead
        var zn = count == 4 ? instruction.GetBits(7, 3) << 2 : instruction.GetBits(6, 4) << 1;
        var hasFourthOpcodeBit = count == 4 && instruction.TestBit(6);
        ArrayOperation operation;

        switch (instruction.GetBits(22, 2) << 1 | instruction.GetBits(12, 1))
        {
            case 0b000 when hasFourthOpcodeBit && opcode == 0:
                operation = EightBitQuadrupleLongMultiply;
                index = index << 2 | instruction.GetBits(1, 2);
                break;
            case 0b001 when hasFourthOpcodeBit && opcode <= 0b001:
                operation = EightBitDotProductOfTwo;
                index = index << 1 | instruction.GetBits(3, 1);
                break;
            case var _ when hasFourthOpcodeBit:
                return Arm64Instruction.Undefined;
            case 0b000:
                operation = GetQuadrupleLongMultiply(instruction.GetBits(3, 2) << 1 | instruction.GetBits(5, 1), false);
                index = index << 2 | instruction.GetBits(1, 2);
                break;
            case 0b001:
                operation = GetHalfPrecisionMultiply(instruction.TestBit(5), instruction.TestBit(4));
                index = index << 1 | instruction.GetBits(3, 1);
                break;
            case 0b010:
                operation = count == 2 ? GetSingleWordOperationOfTwoVectors(opcode) : GetSingleWordOperationOfFourVectors(opcode);
                break;
            case 0b011:
                operation = GetDotProductByElement(opcode);
                break;
            case 0b100 when count == 2 && opcode == 0b100:
                operation = EightBitQuadrupleLongMultiply;
                index = index << 2 | instruction.GetBits(1, 2);
                break;
            case 0b100 when !instruction.TestBit(5) && !instruction.TestBit(11):
                operation = GetQuadrupleLongMultiply(instruction.GetBits(3, 2) << 1, true);
                index = index << 2 | instruction.GetBits(1, 2);
                break;
            case 0b101 or 0b111 when !instruction.TestBit(5):
                operation = GetLongMultiply(instruction.GetBits(3, 1) | instruction.GetBits(4, 1) << 1, instruction.TestBit(22));
                index = index << 1 | instruction.GetBits(2, 1);
                break;
            case 0b101 when instruction.TestBit(4) == (count == 2):
                operation = EightBitLongMultiply;
                index = index << 2 | instruction.GetBits(2, 2);
                break;
            case 0b111 when count == 2 && !instruction.TestBit(4):
                operation = new(Arm64Mnemonic.FVDOT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B);
                index = index << 1 | instruction.GetBits(3, 1);
                break;
            case 0b110 when count == 2 && opcode is 0b100 or 0b101:
                operation = EightBitDotProductOfTwo;
                index = index << 1 | instruction.GetBits(3, 1);
                break;
            case 0b110 when count == 2 && instruction.TestBit(11) && !instruction.TestBit(5):
                //These use the bottom or the top elements of 2 vectors, but have results for 4
                operation = new(instruction.TestBit(4) ? Arm64Mnemonic.FVDOTT : Arm64Mnemonic.FVDOTB, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B);
                index = instruction.GetBits(10, 1) << 1 | instruction.GetBits(3, 1);
                vectorGroupSize = 4;
                break;
            case 0b110:
                operation = GetDoubleWordOperation(opcode, instruction.TestBit(11), count);
                index &= 1;
                break;
            default:
                return Arm64Instruction.Undefined;
        }

        if (operation.IsUndefined)
            return Arm64Instruction.Undefined;

        return Create(
            operation,
            CreateSlice(instruction, operation, vectorGroupSize),
            Arm64SmeMultiVector.CreateGroup(zn, count, operation.VectorArrangement),
            CreateElement(instruction, operation, index));
    }

    /// <summary>
    /// One vector or a group of them with a single vector.
    /// </summary>
    private static Arm64Instruction DisassembleByVector(uint instruction)
    {
        //Only here the group can start with any register, and wraps around after the last one
        var category = instruction.GetBits(10, 3);
        var hasGroup = category is not (0b001 or 0b011);
        var count = instruction.TestBit(20) ? 4 : 2;
        var isEightBitFloat = hasGroup ? HasLowestOpcodeBit(instruction) : instruction.TestBit(20);
        var isMixedDotProduct = category == 0b101 && !instruction.TestBit(22) && instruction.GetBits(3, 2) == 0b11;
        ArrayOperation operation;
        if (isEightBitFloat)
            operation = GetEightBitOperation(instruction);
        else if (category == 0b111)
            operation = instruction.TestBit(4) ? default : GetHalfPrecisionMultiply(instruction.TestBit(22), instruction.TestBit(3));
        else if (isMixedDotProduct)
            operation = new(Arm64Mnemonic.SUDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B);
        else
            operation = GetOperation(instruction, hasGroup);

        if (operation.IsUndefined)
            return Arm64Instruction.Undefined;

        var zn = instruction.GetBits(5, 5);
        return Create(
            operation,
            CreateSlice(instruction, operation, hasGroup ? count : 0),
            hasGroup
                ? Arm64SmeMultiVector.CreateGroup(zn, count, operation.VectorArrangement)
                : Arm64Operand.FromRegister(Arm64Register.Z0 + (int)zn, operation.VectorArrangement),
            Arm64Operand.FromRegister(Arm64Register.Z0 + (int)instruction.GetBits(16, 4), operation.VectorArrangement));
    }

    private static Arm64Instruction DisassembleGroupByGroup(uint instruction)
    {
        //Bit 16 is the size of the groups, so it isn't part of the second one's register number
        var count = instruction.TestBit(16) ? 4 : 2;
        var zn = instruction.GetBits(6, 4) << 1;
        var zm = instruction.GetBits(17, 4) << 1;
        if (!Arm64SmeMultiVector.IsAligned(zn, count) || !Arm64SmeMultiVector.IsAligned(zm, count))
            return Arm64Instruction.Undefined;

        ArrayOperation operation;
        switch (instruction.GetBits(10, 3))
        {
            case 0b001 or 0b011:
                return Arm64Instruction.Undefined;
            case var _ when instruction.TestBit(5):
                operation = HasLowestOpcodeBit(instruction) ? default : GetEightBitOperation(instruction);
                break;
            case 0b100 when instruction.TestBit(3):
                operation = GetHalfPrecisionMultiply(instruction.TestBit(22), instruction.TestBit(4));
                break;
            case 0b000 when instruction.TestBit(2) && instruction.TestBit(4):
                //SUMLALL is USMLALL with the groups swapped
                return Arm64Instruction.Undefined;
            default:
                operation = GetOperation(instruction, true);
                break;
        }

        if (operation.IsUndefined)
            return Arm64Instruction.Undefined;

        return Create(
            operation,
            CreateSlice(instruction, operation, count),
            Arm64SmeMultiVector.CreateGroup(zn, count, operation.VectorArrangement),
            Arm64SmeMultiVector.CreateGroup(zm, count, operation.VectorArrangement));
    }

    /// <summary>
    /// Adds a group of vectors to ZA, or subtracts it.
    /// </summary>
    private static Arm64Instruction DisassembleAccumulation(uint instruction)
    {
        var count = instruction.TestBit(16) ? 4 : 2;
        var zn = instruction.GetBits(5, 5);
        var isWide = instruction.TestBit(22);
        var isInteger = instruction.TestBit(4);
        var isHalfPrecision = instruction.TestBit(18);
        var isSubtraction = instruction.TestBit(3);
        if ((instruction.GetBits(16, 5) & 0b11010) != 0 || isInteger && isHalfPrecision || !Arm64SmeMultiVector.IsAligned(zn, count))
            return Arm64Instruction.Undefined;

        Arm64Mnemonic mnemonic;
        if (isInteger)
            mnemonic = isSubtraction ? Arm64Mnemonic.SUB : Arm64Mnemonic.ADD;
        else if (isHalfPrecision && isWide)
            mnemonic = isSubtraction ? Arm64Mnemonic.BFSUB : Arm64Mnemonic.BFADD;
        else
            mnemonic = isSubtraction ? Arm64Mnemonic.FSUB : Arm64Mnemonic.FADD;

        var arrangement = isHalfPrecision ? Arm64ArrangementSpecifier.H : GetWordArrangement(isWide);
        var operation = new ArrayOperation(mnemonic, arrangement, arrangement);
        return Create(operation, CreateSlice(instruction, operation, count), Arm64SmeMultiVector.CreateGroup(zn, count, arrangement), default);
    }

    /// <summary>
    /// Whether the bit above the slice's offset is set, for the operations where it's part of the opcode. It selects 8-bit floating-point numbers when the last operand is a single vector.
    /// </summary>
    private static bool HasLowestOpcodeBit(uint instruction) => instruction.GetBits(10, 3) switch
    {
        0b000 => instruction.TestBit(1),
        0b010 => instruction.TestBit(2),
        0b100 => instruction.TestBit(3),
        _ => false,
    };

    /// <summary>
    /// The operations on 8-bit floating-point numbers with a single vector or a group as the last operand.
    /// </summary>
    private static ArrayOperation GetEightBitOperation(uint instruction)
    {
        if (instruction.TestBit(22))
            return default;

        return instruction.GetBits(10, 3) switch
        {
            0b000 or 0b001 when instruction.GetBits(2, 3) == 0 => EightBitQuadrupleLongMultiply,
            0b010 or 0b011 when instruction.GetBits(3, 2) == 0 => EightBitLongMultiply,
            0b100 => instruction.TestBit(4) ? EightBitDotProductOfFour : EightBitDotProductOfTwo,
            _ => default,
        };
    }

    /// <summary>
    /// The operations that exist both with a single vector and with a group as the last operand.
    /// </summary>
    private static ArrayOperation GetOperation(uint instruction, bool hasGroup)
    {
        var isWide = instruction.TestBit(22);
        var opcode = instruction.GetBits(3, 2);
        switch (instruction.GetBits(10, 3))
        {
            case 0b000 when !instruction.TestBit(1):
            case 0b001:
                var isMixed = instruction.TestBit(2);

                //Without a group there's no SUMLALL, it would be USMLALL with the vectors swapped
                if (isMixed && (isWide || !hasGroup && instruction.TestBit(4)))
                    return default;
                return GetQuadrupleLongMultiply(instruction.GetBits(2, 3), isWide);
            case 0b010 when !instruction.TestBit(2):
            case 0b011:
                return GetLongMultiply(opcode, isWide);
            case 0b100 when !isWide:
                return opcode switch
                {
                    0b00 => new(Arm64Mnemonic.FDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
                    0b10 => new(Arm64Mnemonic.BFDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
                    _ => default,
                };
            case 0b101 when isWide:
                return new(
                    instruction.TestBit(4) ? Arm64Mnemonic.UDOT : Arm64Mnemonic.SDOT,
                    instruction.TestBit(3) ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.D,
                    Arm64ArrangementSpecifier.H);
            case 0b101:
                return opcode switch
                {
                    0b00 => new(Arm64Mnemonic.SDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
                    0b01 => new(Arm64Mnemonic.USDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
                    0b10 => new(Arm64Mnemonic.UDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
                    _ => default,
                };
            case 0b110:
                var mnemonic = opcode switch
                {
                    0b00 => Arm64Mnemonic.FMLA,
                    0b01 => Arm64Mnemonic.FMLS,
                    0b10 => Arm64Mnemonic.ADD,
                    _ => Arm64Mnemonic.SUB,
                };
                return new(mnemonic, GetWordArrangement(isWide), GetWordArrangement(isWide));
            default:
                return default;
        }
    }

    /// <summary>
    /// Multiplications into elements four times as wide. The opcode's bits are, from the highest on: unsigned, subtracting, mixed signs.
    /// </summary>
    private static ArrayOperation GetQuadrupleLongMultiply(uint opcode, bool isWide)
    {
        var mnemonic = opcode switch
        {
            0b000 => Arm64Mnemonic.SMLALL,
            0b001 => Arm64Mnemonic.USMLALL,
            0b010 => Arm64Mnemonic.SMLSLL,
            0b100 => Arm64Mnemonic.UMLALL,
            0b101 => Arm64Mnemonic.SUMLALL,
            0b110 => Arm64Mnemonic.UMLSLL,
            _ => Arm64Mnemonic.INVALID,
        };
        return new(mnemonic, GetWordArrangement(isWide), isWide ? Arm64ArrangementSpecifier.H : Arm64ArrangementSpecifier.B, 4);
    }

    /// <summary>
    /// Multiplications into elements twice as wide. The opcode's bits are, from the highest on: unsigned or BF16, subtracting.
    /// </summary>
    private static ArrayOperation GetLongMultiply(uint opcode, bool isInteger)
    {
        var mnemonic = opcode switch
        {
            0b00 => isInteger ? Arm64Mnemonic.SMLAL : Arm64Mnemonic.FMLAL,
            0b01 => isInteger ? Arm64Mnemonic.SMLSL : Arm64Mnemonic.FMLSL,
            0b10 => isInteger ? Arm64Mnemonic.UMLAL : Arm64Mnemonic.BFMLAL,
            _ => isInteger ? Arm64Mnemonic.UMLSL : Arm64Mnemonic.BFMLSL,
        };
        return new(mnemonic, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H, 2);
    }

    private static ArrayOperation GetHalfPrecisionMultiply(bool isBrainFloat, bool isSubtraction)
    {
        Arm64Mnemonic mnemonic;
        if (isBrainFloat)
            mnemonic = isSubtraction ? Arm64Mnemonic.BFMLS : Arm64Mnemonic.BFMLA;
        else
            mnemonic = isSubtraction ? Arm64Mnemonic.FMLS : Arm64Mnemonic.FMLA;
        return new(mnemonic, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.H);
    }

    private static ArrayOperation GetSingleWordOperationOfTwoVectors(uint opcode) => opcode switch
    {
        0b000 => new(Arm64Mnemonic.FMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
        0b001 => new(Arm64Mnemonic.FVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b010 => new(Arm64Mnemonic.FMLS, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
        0b011 => new(Arm64Mnemonic.BFVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b100 => new(Arm64Mnemonic.SVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b110 => new(Arm64Mnemonic.UVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b111 => EightBitDotProductOfFour,
        _ => default,
    };

    private static ArrayOperation GetSingleWordOperationOfFourVectors(uint opcode) => opcode switch
    {
        0b000 => new(Arm64Mnemonic.FMLA, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
        0b001 => EightBitDotProductOfFour,
        0b010 => new(Arm64Mnemonic.FMLS, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
        0b100 => new(Arm64Mnemonic.SVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b101 => new(Arm64Mnemonic.USVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b110 => new(Arm64Mnemonic.UVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b111 => new(Arm64Mnemonic.SUVDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        _ => default,
    };

    private static ArrayOperation GetDotProductByElement(uint opcode) => opcode switch
    {
        0b000 => new(Arm64Mnemonic.SDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b001 => new(Arm64Mnemonic.FDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b010 => new(Arm64Mnemonic.UDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b011 => new(Arm64Mnemonic.BFDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b100 => new(Arm64Mnemonic.SDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b101 => new(Arm64Mnemonic.USDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        0b110 => new(Arm64Mnemonic.UDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
        _ => new(Arm64Mnemonic.SUDOT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B),
    };

    private static ArrayOperation GetDoubleWordOperation(uint opcode, bool isVertical, int count)
    {
        if (isVertical)
        {
            return opcode switch
            {
                0b001 when count == 4 => new(Arm64Mnemonic.SVDOT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
                0b011 when count == 4 => new(Arm64Mnemonic.UVDOT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
                _ => default,
            };
        }

        return opcode switch
        {
            0b000 => new(Arm64Mnemonic.FMLA, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D),
            0b001 => new(Arm64Mnemonic.SDOT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
            0b010 => new(Arm64Mnemonic.FMLS, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D),
            0b011 => new(Arm64Mnemonic.UDOT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
            _ => default,
        };
    }

    private static Arm64ArrangementSpecifier GetWordArrangement(bool isWide) => isWide ? Arm64ArrangementSpecifier.D : Arm64ArrangementSpecifier.S;

    /// <summary>
    /// The ZA array vectors: W8 to W11 plus an offset, which has fewer bits the more of them are used, and is a multiple of <see cref="ArrayOperation.SliceCount"/>.
    /// </summary>
    private static Arm64Operand CreateSlice(uint instruction, in ArrayOperation operation, int vectorGroupSize)
    {
        var offsetBitCount = vectorGroupSize == 0 ? 4 : 3;
        if (operation.SliceCount == 2)
            offsetBitCount -= 1;
        else if (operation.SliceCount == 4)
            offsetBitCount -= 2;

        return new()
        {
            Kind = Arm64OperandKind.Slice,
            Register = Arm64Register.ZA,
            Arrangement = operation.ArrayArrangement,
            IndexRegister = Arm64Register.W8 + (int)instruction.GetBits(13, 2),
            Immediate = instruction.GetBits(0, offsetBitCount) * operation.SliceCount,
            SliceCount = operation.SliceCount,
            VectorGroupSize = vectorGroupSize,
        };
    }

    private static Arm64Operand CreateElement(uint instruction, in ArrayOperation operation, uint index)
    {
        var element = Arm64Operand.FromElement(Arm64Register.Z0 + (int)instruction.GetBits(16, 4), operation.VectorArrangement, (int)index);

        //Only the dot products have wider results that don't take several ZA array vectors
        var isDotProduct = operation.SliceCount == 1 && operation.ArrayArrangement != operation.VectorArrangement;
        return isDotProduct ? Arm64SveUtils.ToDotProductGroup(element, operation.ArrayArrangement) : element;
    }

    private static Arm64Instruction Create(in ArrayOperation operation, in Arm64Operand slice, in Arm64Operand first, in Arm64Operand second) => new()
    {
        Mnemonic = operation.Mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableMatrixExtension,
        Op0 = slice,
        Op1 = first,
        Op2 = second,
    };
}
