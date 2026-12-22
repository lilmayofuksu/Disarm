namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE permutes, broadcasts and bitwise immediates (top byte 0x05).
/// </summary>
internal static class Arm64SvePermute
{
    private const uint ByteSize = 0;
    private const uint HalfwordSize = 1;
    private const uint WordSize = 2;
    private const uint DoublewordSize = 3;
    private const uint QuadwordSize = 4;

    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (!instruction.TestBit(21))
            return DisassembleImmediate(instruction);

        return instruction.GetBits(13, 3) switch
        {
            0b000 => DisassembleExtractOrQuadwordInterleave(instruction),
            0b001 => DisassembleUnpredicatedPermute(instruction),
            0b010 => DisassemblePredicatePermute(instruction),
            0b011 => DisassembleInterleave(instruction),
            0b100 => DisassemblePredicatedPermute(instruction),
            0b101 => DisassemblePredicatedGeneralRegisterOrZeroingPermute(instruction),
            _ => DisassembleSelect(instruction),
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.CPY:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                break;
            case Arm64Mnemonic.FCPY:
                instruction.Mnemonic = Arm64Mnemonic.FMOV;
                break;
            case Arm64Mnemonic.DUP:
                instruction.Mnemonic = Arm64Mnemonic.MOV;

                //The first element is the scalar register of the same number
                if (instruction.Op1Kind == Arm64OperandKind.VectorRegisterElement && instruction.Op1VectorElement.Index == 0)
                    instruction.Op1 = Arm64Operand.FromRegister(Arm64SveUtils.ToScalarRegister(encoding.GetBits(5, 5), GetLowestSetBit(encoding.GetBits(16, 5))));
                break;
            case Arm64Mnemonic.DUPM when IsMoveMaskPreferred(instruction.Op0Arrangement, instruction.Op1Imm):
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                break;
            case Arm64Mnemonic.SEL when instruction.Op0Reg == instruction.Op3Reg:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                instruction.Op1 = Arm64Operand.FromPredicate(instruction.Op1Reg, Arm64PredicateMode.Merging);
                instruction.Op3 = default;
                break;
        }
    }

    private static Arm64Instruction DisassembleImmediate(uint instruction)
    {
        if (instruction.TestBit(20))
        {
            if (!instruction.TestBit(15))
                return DisassembleCopyImmediate(instruction);

            return instruction.GetBits(13, 2) == 0b10 ? DisassembleCopyFloatingPointImmediate(instruction) : Arm64Instruction.Undefined;
        }

        return instruction.GetBits(18, 2) == 0 ? DisassembleBitwiseImmediate(instruction) : Arm64Instruction.Undefined;
    }

    private static Arm64Instruction DisassembleBitwiseImmediate(uint instruction)
    {
        if (!Arm64CommonUtils.TryDecodeBitMask(instruction.GetBits(5, 13), 64, out var mask))
            return Arm64Instruction.Undefined;

        //The highest set bit of N:NOT(imms) is the size of the element that repeats, down to 2 bits. The smallest vector element has 8.
        var elementSizeField = (instruction.TestBit(17) ? 0x40u : 0) | ~instruction.GetBits(5, 6) & 0x3F;
        var size = elementSizeField switch
        {
            >= 0x40 => DoublewordSize,
            >= 0x20 => WordSize,
            >= 0x10 => HalfwordSize,
            _ => ByteSize,
        };

        var immediate = Arm64Operand.FromImmediate(TruncateToElement((long)mask, size));
        var destination = GetVector(instruction, 0, size);

        return instruction.GetBits(22, 2) switch
        {
            0b00 => Create(Arm64Mnemonic.ORR, destination, destination, immediate),
            0b01 => Create(Arm64Mnemonic.EOR, destination, destination, immediate),
            0b10 => Create(Arm64Mnemonic.AND, destination, destination, immediate),
            _ => Create(Arm64Mnemonic.DUPM, destination, immediate),
        };
    }

    private static Arm64Instruction DisassembleCopyImmediate(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var isShifted = instruction.TestBit(13);
        if (isShifted && size == ByteSize)
            return Arm64Instruction.Undefined;

        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(16, 4), instruction.TestBit(14) ? Arm64PredicateMode.Merging : Arm64PredicateMode.Zeroing);
        var value = instruction.GetSignedBits(5, 8);

        //A shifted zero has to show its shift, since a plain one is another encoding
        var immediate = isShifted && value == 0
            ? Arm64Operand.FromShiftedImmediate(0, Arm64ShiftType.LSL, 8)
            : Arm64Operand.FromImmediate(TruncateToElement(isShifted ? value * 256 : value, size));

        return Create(Arm64Mnemonic.CPY, GetVector(instruction, 0, size), predicate, immediate);
    }

    private static Arm64Instruction DisassembleCopyFloatingPointImmediate(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        if (size == ByteSize)
            return Arm64Instruction.Undefined;

        //The immediate stands for the same number in every element size
        var immediate = Arm64Operand.FromFloatingPointImmediate(Arm64CommonUtils.DecodeFPImm(instruction.GetBits(5, 8)));
        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(16, 4), Arm64PredicateMode.Merging);

        return Create(Arm64Mnemonic.FCPY, GetVector(instruction, 0, size), predicate, immediate);
    }

    private static Arm64Instruction DisassembleExtractOrQuadwordInterleave(uint instruction)
    {
        var operation = instruction.GetBits(10, 3);
        var destination = GetVector(instruction, 0, ByteSize);

        switch (instruction.GetBits(22, 2))
        {
            case 0b00:
                return Create(Arm64Mnemonic.EXT, destination, destination, GetVector(instruction, 5, ByteSize), GetExtractIndex(instruction));
            case 0b01:
                return Create(Arm64Mnemonic.EXT, destination, GetVectorPair(instruction, ByteSize), GetExtractIndex(instruction));
            case 0b10 when operation is not (0b100 or 0b101):
                //TRN1 and TRN2 are two further than they are for the other element sizes
                return CreateInterleave(instruction, operation >= 0b110 ? operation - 2 : operation, QuadwordSize);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Operand GetExtractIndex(uint instruction) => Arm64Operand.FromImmediate(instruction.GetBits(16, 5) << 3 | instruction.GetBits(10, 3));

    private static Arm64Instruction DisassembleInterleave(uint instruction)
    {
        var operation = instruction.GetBits(10, 3);
        return operation > 0b101 ? Arm64Instruction.Undefined : CreateInterleave(instruction, operation, instruction.GetBits(22, 2));
    }

    private static Arm64Instruction CreateInterleave(uint instruction, uint operation, uint size) =>
        Create(GetInterleaveMnemonic(operation), GetVector(instruction, 0, size), GetVector(instruction, 5, size), GetVector(instruction, 16, size));

    private static Arm64Mnemonic GetInterleaveMnemonic(uint operation) => operation switch
    {
        0b000 => Arm64Mnemonic.ZIP1,
        0b001 => Arm64Mnemonic.ZIP2,
        0b010 => Arm64Mnemonic.UZP1,
        0b011 => Arm64Mnemonic.UZP2,
        0b100 => Arm64Mnemonic.TRN1,
        _ => Arm64Mnemonic.TRN2,
    };

    private static Arm64Instruction DisassemblePredicatePermute(uint instruction)
    {
        if (instruction.TestBit(9) || instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(22, 2);
        var operation = instruction.GetBits(10, 3);

        if (!instruction.TestBit(20))
        {
            return operation > 0b101
                ? Arm64Instruction.Undefined
                : Create(GetInterleaveMnemonic(operation), GetPredicateVector(instruction, 0, size), GetPredicateVector(instruction, 5, size), GetPredicateVector(instruction, 16, size));
        }

        if (operation != 0)
            return Arm64Instruction.Undefined;

        return instruction.GetBits(16, 4) switch
        {
            0b0000 when size == 0 => Create(Arm64Mnemonic.PUNPKLO, GetPredicateVector(instruction, 0, HalfwordSize), GetPredicateVector(instruction, 5, ByteSize)),
            0b0001 when size == 0 => Create(Arm64Mnemonic.PUNPKHI, GetPredicateVector(instruction, 0, HalfwordSize), GetPredicateVector(instruction, 5, ByteSize)),
            0b0100 => Create(Arm64Mnemonic.REV, GetPredicateVector(instruction, 0, size), GetPredicateVector(instruction, 5, size)),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleUnpredicatedPermute(uint instruction)
    {
        var size = instruction.GetBits(22, 2);

        return instruction.GetBits(10, 3) switch
        {
            0b000 => DisassembleBroadcastElement(instruction),
            0b001 => DisassembleQuadwordPermute(instruction),
            0b010 => Create(Arm64Mnemonic.TBL, GetVector(instruction, 0, size), GetVectorPair(instruction, size), GetVector(instruction, 16, size)),
            0b011 => Create(Arm64Mnemonic.TBX, GetVector(instruction, 0, size), GetVector(instruction, 5, size), GetVector(instruction, 16, size)),
            0b100 => Create(Arm64Mnemonic.TBL, GetVector(instruction, 0, size), Arm64Operand.FromRegisterList(instruction.GetZ(5), 1, Arm64SveUtils.ToArrangement(size)), GetVector(instruction, 16, size)),
            0b101 => Create(Arm64Mnemonic.TBXQ, GetVector(instruction, 0, size), GetVector(instruction, 5, size), GetVector(instruction, 16, size)),
            0b110 => DisassembleOneSourcePermute(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleBroadcastElement(uint instruction)
    {
        var elementField = instruction.GetBits(16, 5);
        if (elementField == 0)
            return Arm64Instruction.Undefined;

        var size = GetLowestSetBit(elementField);
        var index = (instruction.GetBits(22, 2) << 5 | elementField) >> (int)(size + 1);

        return Create(Arm64Mnemonic.DUP, GetVector(instruction, 0, size), GetVectorElement(instruction, size, index));
    }

    private static Arm64Instruction DisassembleQuadwordPermute(uint instruction)
    {
        switch (instruction.GetBits(22, 2))
        {
            case 0b00 when instruction.GetBits(16, 4) != 0:
                var size = GetLowestSetBit(instruction.GetBits(16, 4));
                return Create(Arm64Mnemonic.DUPQ, GetVector(instruction, 0, size), GetVectorElement(instruction, size, instruction.GetBits(16, 5) >> (int)(size + 1)));
            case 0b01 when !instruction.TestBit(20):
                var destination = GetVector(instruction, 0, ByteSize);
                return Create(Arm64Mnemonic.EXTQ, destination, destination, GetVector(instruction, 5, ByteSize), Arm64Operand.FromImmediate(instruction.GetBits(16, 4)));
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassembleOneSourcePermute(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var operation = instruction.GetBits(16, 5);

        return operation switch
        {
            0b00000 => Create(Arm64Mnemonic.DUP, GetVector(instruction, 0, size), GetGeneralRegisterOrStackPointer(instruction, size)),
            0b00100 => Create(Arm64Mnemonic.INSR, GetVector(instruction, 0, size), GetGeneralRegister(instruction, 5, size)),
            >= 0b01000 and <= 0b01111 => DisassemblePredicateMove(instruction),
            0b10000 when size != ByteSize => CreateUnpack(Arm64Mnemonic.SUNPKLO, instruction, size),
            0b10001 when size != ByteSize => CreateUnpack(Arm64Mnemonic.SUNPKHI, instruction, size),
            0b10010 when size != ByteSize => CreateUnpack(Arm64Mnemonic.UUNPKLO, instruction, size),
            0b10011 when size != ByteSize => CreateUnpack(Arm64Mnemonic.UUNPKHI, instruction, size),
            0b10100 => Create(Arm64Mnemonic.INSR, GetVector(instruction, 0, size), GetScalar(instruction, 5, size)),
            0b11000 => Create(Arm64Mnemonic.REV, GetVector(instruction, 0, size), GetVector(instruction, 5, size)),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction CreateUnpack(Arm64Mnemonic mnemonic, uint instruction, uint size) =>
        Create(mnemonic, GetVector(instruction, 0, size), GetVector(instruction, 5, size - 1));

    private static Arm64Instruction DisassemblePredicateMove(uint instruction)
    {
        //The highest set bit is the element size, the bits below it are the index
        var elementField = instruction.GetBits(22, 2) << 2 | instruction.GetBits(17, 2);
        if (elementField == 0)
            return Arm64Instruction.Undefined;

        var size = elementField switch
        {
            >= 0b1000 => DoublewordSize,
            >= 0b0100 => WordSize,
            >= 0b0010 => HalfwordSize,
            _ => ByteSize,
        };
        var index = (int)(elementField - (1u << (int)size));

        //A predicate for bytes takes all the bits a vector has for one, smaller ones only the part the index selects
        var isToVector = instruction.TestBit(16);
        var vectorRegister = instruction.GetZ(isToVector ? 0 : 5);
        var vector = size == ByteSize ? Arm64Operand.FromRegister(vectorRegister) : Arm64Operand.FromElement(vectorRegister, Arm64ArrangementSpecifier.None, index);

        if (isToVector)
            return instruction.TestBit(9) ? Arm64Instruction.Undefined : Create(Arm64Mnemonic.PMOV, vector, GetPredicateVector(instruction, 5, size));

        return instruction.TestBit(4) ? Arm64Instruction.Undefined : Create(Arm64Mnemonic.PMOV, GetPredicateVector(instruction, 0, size), vector);
    }

    private static Arm64Instruction DisassemblePredicatedPermute(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.None);
        var destination = GetVector(instruction, 0, size);
        var source = GetVector(instruction, 5, size);
        var scalarDestination = GetScalar(instruction, 0, size);

        switch (instruction.GetBits(16, 5))
        {
            case 0b00000:
                return Create(Arm64Mnemonic.CPY, destination, ToMerging(predicate), GetScalar(instruction, 5, size));
            case 0b00001:
                return Create(Arm64Mnemonic.COMPACT, destination, predicate, source);
            case 0b00010:
                return Create(Arm64Mnemonic.LASTA, scalarDestination, predicate, source);
            case 0b00011:
                return Create(Arm64Mnemonic.LASTB, scalarDestination, predicate, source);
            case >= 0b00100 and <= 0b00111 or 0b01110:
                return DisassembleReverseWithinElements(instruction, Arm64PredicateMode.Merging);
            case 0b01000:
                return Create(Arm64Mnemonic.CLASTA, destination, predicate, destination, source);
            case 0b01001:
                return Create(Arm64Mnemonic.CLASTB, destination, predicate, destination, source);
            case 0b01010:
                return Create(Arm64Mnemonic.CLASTA, scalarDestination, predicate, scalarDestination, source);
            case 0b01011:
                return Create(Arm64Mnemonic.CLASTB, scalarDestination, predicate, scalarDestination, source);
            case 0b01100:
                return Create(Arm64Mnemonic.SPLICE, destination, predicate, destination, source);
            case 0b01101:
                return Create(Arm64Mnemonic.SPLICE, destination, predicate, GetVectorPair(instruction, size));
            case 0b10001:
                return Create(Arm64Mnemonic.EXPAND, destination, predicate, source);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// REVB, REVH, REVW, RBIT and REVD. The last one swaps the halves of quadwords, for which the size field is 0.
    /// </summary>
    private static Arm64Instruction DisassembleReverseWithinElements(uint instruction, Arm64PredicateMode mode)
    {
        var size = instruction.GetBits(22, 2);
        var mnemonic = instruction.GetBits(16, 4) switch
        {
            0b0100 when size > ByteSize => Arm64Mnemonic.REVB,
            0b0101 when size > HalfwordSize => Arm64Mnemonic.REVH,
            0b0110 when size > WordSize => Arm64Mnemonic.REVW,
            0b0111 => Arm64Mnemonic.RBIT,
            0b1110 when size == ByteSize => Arm64Mnemonic.REVD,
            _ => Arm64Mnemonic.INVALID,
        };
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var elementSize = mnemonic == Arm64Mnemonic.REVD ? QuadwordSize : size;
        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), mode);
        return Create(mnemonic, GetVector(instruction, 0, elementSize), predicate, GetVector(instruction, 5, elementSize));
    }

    private static Arm64Instruction DisassemblePredicatedGeneralRegisterOrZeroingPermute(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 3), Arm64PredicateMode.None);
        var destination = GetGeneralRegister(instruction, 0, size);
        var source = GetVector(instruction, 5, size);

        return instruction.GetBits(16, 5) switch
        {
            0b00000 => Create(Arm64Mnemonic.LASTA, destination, predicate, source),
            0b00001 => Create(Arm64Mnemonic.LASTB, destination, predicate, source),
            >= 0b00100 and <= 0b00111 or 0b01110 => DisassembleReverseWithinElements(instruction, Arm64PredicateMode.Zeroing),
            0b01000 => Create(Arm64Mnemonic.CPY, GetVector(instruction, 0, size), ToMerging(predicate), GetGeneralRegisterOrStackPointer(instruction, size)),
            0b10000 => Create(Arm64Mnemonic.CLASTA, destination, predicate, destination, source),
            0b10001 => Create(Arm64Mnemonic.CLASTB, destination, predicate, destination, source),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleSelect(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var predicate = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 4), Arm64PredicateMode.None);

        return Create(Arm64Mnemonic.SEL, GetVector(instruction, 0, size), predicate, GetVector(instruction, 5, size), GetVector(instruction, 16, size));
    }

    /// <summary>
    /// Whether MOV is the preferred form of a DUPM. It isn't when a DUP with an 8-bit immediate, shifted or not, makes the same vector.
    /// </summary>
    private static bool IsMoveMaskPreferred(Arm64ArrangementSpecifier arrangement, long element)
    {
        if (arrangement == Arm64ArrangementSpecifier.B)
            return false;

        var value = arrangement switch
        {
            Arm64ArrangementSpecifier.H => (short)element,
            Arm64ArrangementSpecifier.S => (int)element,
            _ => element,
        };

        var fitsUnshifted = value is >= sbyte.MinValue and <= sbyte.MaxValue;
        var fitsShifted = (value & 0xFF) == 0 && value is >= short.MinValue and <= short.MaxValue;
        return !fitsUnshifted && !fitsShifted;
    }

    private static long TruncateToElement(long value, uint size) => size == DoublewordSize ? value : value & (1L << (8 << (int)size)) - 1;

    private static uint GetLowestSetBit(uint value)
    {
        var position = 0u;
        while ((value >> (int)position & 1) == 0)
            position++;
        return position;
    }

    private static Arm64Operand ToMerging(Arm64Operand predicate) => predicate with { PredicateMode = Arm64PredicateMode.Merging };

    private static Arm64Operand GetVector(uint instruction, int lowestBit, uint size) =>
        Arm64Operand.FromRegister(instruction.GetZ(lowestBit), Arm64SveUtils.ToArrangement(size));

    private static Arm64Operand GetVectorPair(uint instruction, uint size) =>
        Arm64Operand.FromRegisterList(instruction.GetZ(5), 2, Arm64SveUtils.ToArrangement(size));

    private static Arm64Operand GetVectorElement(uint instruction, uint size, uint index) =>
        Arm64Operand.FromElement(instruction.GetZ(5), Arm64SveUtils.ToArrangement(size), (int)index);

    private static Arm64Operand GetPredicateVector(uint instruction, int lowestBit, uint size) =>
        Arm64Operand.FromRegister(instruction.GetPredicate(lowestBit, 4), Arm64SveUtils.ToArrangement(size));

    private static Arm64Operand GetScalar(uint instruction, int lowestBit, uint size) =>
        Arm64Operand.FromRegister(Arm64SveUtils.ToScalarRegister(instruction.GetBits(lowestBit, 5), size));

    /// <summary>
    /// The general-purpose register that holds an element of the given size, where number 31 is the zero register.
    /// </summary>
    private static Arm64Operand GetGeneralRegister(uint instruction, int lowestBit, uint size) =>
        Arm64Operand.FromRegister(size == DoublewordSize ? instruction.GetX(lowestBit) : instruction.GetW(lowestBit));

    private static Arm64Operand GetGeneralRegisterOrStackPointer(uint instruction, uint size) =>
        Arm64Operand.FromRegister(DisassembleExtensions.ToRegisterOrSp(instruction.GetBits(5, 5), size == DoublewordSize));

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic, Arm64Operand op0, Arm64Operand op1, Arm64Operand op2 = default, Arm64Operand op3 = default) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = op0,
        Op1 = op1,
        Op2 = op2,
        Op3 = op3,
    };
}
