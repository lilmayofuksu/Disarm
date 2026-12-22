namespace Disarm.InternalDisassembly;

/// <summary>
/// Vector instructions that combine a register with a single element, or a group of them, of another one.
/// </summary>
internal static class Arm64VectorByElement
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 4);
        if (instruction.TestBit(29))
        {
            return opcode switch
            {
                0b0001 or 0b0011 or 0b0101 or 0b0111 => ComplexMultiplication(instruction),
                0b1000 when size is 0b00 or 0b01 => WideningInterleaved(instruction),
                0b1000 or 0b1100 => WideningFloatingPoint(instruction),
                0b1001 => FloatingPoint(instruction),
                0b1110 => DotProduct(instruction),
                _ => Integer(instruction),
            };
        }

        return opcode switch
        {
            0b0000 or 0b1111 when size == 0b11 => WideningInterleaved(instruction),
            0b0000 when size != 0b10 => DotProduct(instruction),
            0b0000 or 0b0100 => WideningFloatingPoint(instruction),
            0b1001 when size == 0b01 => DotProduct(instruction),
            0b0001 or 0b0101 or 0b1001 => FloatingPoint(instruction),
            0b1110 or 0b1111 => DotProduct(instruction),
            _ => Integer(instruction),
        };
    }

    private static Arm64Instruction Integer(uint instruction)
    {
        var q = instruction.TestBit(30);
        var u = instruction.TestBit(29);
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(12, 4);

        var mnemonic = opcode switch
        {
            0b0000 when u => Arm64Mnemonic.MLA,
            0b0010 when u => q ? Arm64Mnemonic.UMLAL2 : Arm64Mnemonic.UMLAL,
            0b0010 => q ? Arm64Mnemonic.SMLAL2 : Arm64Mnemonic.SMLAL,
            0b0011 when !u => q ? Arm64Mnemonic.SQDMLAL2 : Arm64Mnemonic.SQDMLAL,
            0b0100 when u => Arm64Mnemonic.MLS,
            0b0110 when u => q ? Arm64Mnemonic.UMLSL2 : Arm64Mnemonic.UMLSL,
            0b0110 => q ? Arm64Mnemonic.SMLSL2 : Arm64Mnemonic.SMLSL,
            0b0111 when !u => q ? Arm64Mnemonic.SQDMLSL2 : Arm64Mnemonic.SQDMLSL,
            0b1000 when !u => Arm64Mnemonic.MUL,
            0b1010 when u => q ? Arm64Mnemonic.UMULL2 : Arm64Mnemonic.UMULL,
            0b1010 => q ? Arm64Mnemonic.SMULL2 : Arm64Mnemonic.SMULL,
            0b1011 when !u => q ? Arm64Mnemonic.SQDMULL2 : Arm64Mnemonic.SQDMULL,
            0b1100 when !u => Arm64Mnemonic.SQDMULH,
            0b1101 => u ? Arm64Mnemonic.SQRDMLAH : Arm64Mnemonic.SQRDMULH,
            0b1111 when u => Arm64Mnemonic.SQRDMLSH,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID || size is not (0b01 or 0b10))
            return Arm64Instruction.Undefined;

        var isWidening = opcode is 0b0010 or 0b0011 or 0b0110 or 0b0111 or 0b1010 or 0b1011;
        var source = Arm64VectorArithmetic.GetArrangement(size, q);
        var destination = isWidening ? Arm64VectorArithmetic.GetArrangement(size + 1, true) : source;
        return Create(instruction, mnemonic, destination, source, GetElement(instruction, size));
    }

    private static Arm64Instruction FloatingPoint(uint instruction)
    {
        var q = instruction.TestBit(30);
        var mnemonic = instruction.GetBits(12, 4) switch
        {
            0b0001 => Arm64Mnemonic.FMLA,
            0b0101 => Arm64Mnemonic.FMLS,
            _ => instruction.TestBit(29) ? Arm64Mnemonic.FMULX : Arm64Mnemonic.FMUL,
        };

        //Half precision takes the size that would be bytes, while the one of halfwords isn't allocated
        var size = instruction.GetBits(22, 2);
        if (size == 0b01 || size == 0b11 && (!q || instruction.TestBit(21)))
            return Arm64Instruction.Undefined;
        if (size == 0b00)
            size = 0b01;

        var arrangement = Arm64VectorArithmetic.GetArrangement(size, q);
        return Create(instruction, mnemonic, arrangement, arrangement, GetElement(instruction, size));
    }

    private static Arm64Instruction WideningFloatingPoint(uint instruction)
    {
        if (instruction.GetBits(22, 2) != 0b10)
            return Arm64Instruction.Undefined;

        var q = instruction.TestBit(30);
        var isUpperHalf = instruction.TestBit(29);
        var isSubtraction = instruction.TestBit(14);

        var mnemonic = isSubtraction
            ? isUpperHalf ? Arm64Mnemonic.FMLSL2 : Arm64Mnemonic.FMLSL
            : isUpperHalf ? Arm64Mnemonic.FMLAL2 : Arm64Mnemonic.FMLAL;

        var source = q ? Arm64ArrangementSpecifier.FourH : Arm64ArrangementSpecifier.TwoH;
        return Create(instruction, mnemonic, Arm64VectorArithmetic.GetArrangement(0b10, q), source, GetElement(instruction, 0b01));
    }

    private static Arm64Instruction ComplexMultiplication(uint instruction)
    {
        var q = instruction.TestBit(30);
        var size = instruction.GetBits(22, 2);
        var l = instruction.GetBits(21, 1);
        var h = instruction.GetBits(11, 1);

        //The index counts pairs of elements, and has to be one that a register of this length has
        var isAllocated = size switch
        {
            0b01 => q || h == 0,
            0b10 => q && l == 0,
            _ => false,
        };

        if (!isAllocated)
            return Arm64Instruction.Undefined;

        var arrangement = Arm64VectorArithmetic.GetArrangement(size, q);
        var element = size == 0b01
            ? CreateElement(instruction.GetBits(16, 5), Arm64VectorElementWidth.H, h << 1 | l)
            : CreateElement(instruction.GetBits(16, 5), Arm64VectorElementWidth.S, h);

        var decoded = Create(instruction, Arm64Mnemonic.FCMLA, arrangement, arrangement, element);
        decoded.Op3 = Arm64Operand.FromImmediate(instruction.GetBits(13, 2) * 90);
        return decoded;
    }

    /// <summary>
    /// The widening multiplications that take every second or fourth element of a full register. Q is part of which ones that are.
    /// </summary>
    private static Arm64Instruction WideningInterleaved(uint instruction)
    {
        var q = instruction.TestBit(30);

        var (mnemonic, destinationSize, sourceSize) = instruction.GetBits(12, 4) switch
        {
            0b0000 => (q ? Arm64Mnemonic.FMLALT : Arm64Mnemonic.FMLALB, 0b01u, 0b00u),
            0b1000 => (Arm64VectorArithmetic.GetLongWideningMnemonic(instruction), 0b10u, 0b00u),
            _ => (q ? Arm64Mnemonic.BFMLALT : Arm64Mnemonic.BFMLALB, 0b10u, 0b01u),
        };

        var destination = Arm64VectorArithmetic.GetArrangement(destinationSize, true);
        var source = Arm64VectorArithmetic.GetArrangement(sourceSize, true);
        return Create(instruction, mnemonic, destination, source, GetElement(instruction, sourceSize));
    }

    private static Arm64Instruction DotProduct(uint instruction)
    {
        var q = instruction.TestBit(30);

        //opcode:size
        var (mnemonic, destinationSize, sourceSize) = (instruction.GetBits(12, 4) << 2 | instruction.GetBits(22, 2)) switch
        {
            0b0000_00 => (Arm64Mnemonic.FDOT, 0b10u, 0b00u),
            0b0000_01 => (Arm64Mnemonic.FDOT, 0b01u, 0b00u),
            0b1001_01 => (Arm64Mnemonic.FDOT, 0b10u, 0b01u),
            0b1110_10 => (instruction.TestBit(29) ? Arm64Mnemonic.UDOT : Arm64Mnemonic.SDOT, 0b10u, 0b00u),
            0b1111_00 => (Arm64Mnemonic.SUDOT, 0b10u, 0b00u),
            0b1111_01 => (Arm64Mnemonic.BFDOT, 0b10u, 0b01u),
            0b1111_10 => (Arm64Mnemonic.USDOT, 0b10u, 0b00u),
            _ => (Arm64Mnemonic.INVALID, 0u, 0u),
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        //The index counts groups of elements that are together as large as one of the destination
        var element = GetElement(instruction, destinationSize);
        var groupArrangement = sourceSize == 0b01
            ? Arm64ArrangementSpecifier.TwoH
            : destinationSize == 0b01 ? Arm64ArrangementSpecifier.TwoB : Arm64ArrangementSpecifier.FourB;
        var group = Arm64Operand.FromElement(element.Register, groupArrangement, element.VectorElement.Index);

        var destination = Arm64VectorArithmetic.GetArrangement(destinationSize, q);
        return Create(instruction, mnemonic, destination, Arm64VectorArithmetic.GetArrangement(sourceSize, q), group);
    }

    /// <summary>
    /// Reads the element for a size. The smaller the elements are, the more bits their index takes: H, then L, then M and the bit below it,
    /// which otherwise belong to the register.
    /// </summary>
    private static Arm64Operand GetElement(uint instruction, uint size)
    {
        var h = instruction.GetBits(11, 1);
        var l = instruction.GetBits(21, 1);
        var m = instruction.GetBits(20, 1);

        return size switch
        {
            0b00 => CreateElement(instruction.GetBits(16, 3), Arm64VectorElementWidth.B, h << 3 | l << 2 | m << 1 | instruction.GetBits(19, 1)),
            0b01 => CreateElement(instruction.GetBits(16, 4), Arm64VectorElementWidth.H, h << 2 | l << 1 | m),
            0b10 => CreateElement(instruction.GetBits(16, 5), Arm64VectorElementWidth.S, h << 1 | l),
            _ => CreateElement(instruction.GetBits(16, 5), Arm64VectorElementWidth.D, h),
        };
    }

    public static Arm64Operand CreateElement(uint register, Arm64VectorElementWidth width, uint index) => new()
    {
        Kind = Arm64OperandKind.VectorRegisterElement,
        Register = Arm64Register.V0 + (int)register,
        VectorElement = new(width, (int)index),
    };

    private static Arm64Instruction Create(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source, Arm64Operand element) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdVectorMath,
        Op0 = Arm64VectorArithmetic.GetVector(instruction, 0, destination),
        Op1 = Arm64VectorArithmetic.GetVector(instruction, 5, source),
        Op2 = element,
    };
}
