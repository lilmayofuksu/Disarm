namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE integer and bitwise arithmetic, shifts, element counts (top byte 0x04).
/// </summary>
internal static class Arm64SveInteger
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (!instruction.TestBit(21))
            return Arm64SveIntegerPredicated.Disassemble(instruction);

        return instruction.GetBits(13, 3) switch
        {
            0b000 => AddSubtract(instruction),
            0b001 => Bitwise(instruction),
            0b010 when instruction.TestBit(12) => VectorLength(instruction),
            0b010 => Index(instruction),
            0b011 => Multiply(instruction),
            0b100 => Shift(instruction),
            0b101 when instruction.TestBit(12) => FloatingPointHelpersAndMovePrefix(instruction),
            0b101 => VectorAddress(instruction),
            _ => Arm64SveIntegerElementCount.Disassemble(instruction),
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        //ORR (vectors, unpredicated) of a register with itself is a move
        if ((encoding & 0xFFE0FC00) == 0x04603000 && encoding.GetBits(5, 5) == encoding.GetBits(16, 5))
        {
            instruction.Mnemonic = Arm64Mnemonic.MOV;
            instruction.Op2 = default;
        }
    }

    /// <summary>
    /// Creates an instruction, or an undefined one when <paramref name="mnemonic"/> is <see cref="Arm64Mnemonic.INVALID"/>.
    /// </summary>
    internal static Arm64Instruction Create(Arm64Mnemonic mnemonic, Arm64Operand op0, Arm64Operand op1, Arm64Operand op2 = default, Arm64Operand op3 = default)
    {
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = op0,
            Op1 = op1,
            Op2 = op2,
            Op3 = op3,
        };
    }

    internal static Arm64Operand GetVector(uint instruction, int lowestBit, uint size) =>
        Arm64Operand.FromRegister(instruction.GetZ(lowestBit), Arm64SveUtils.ToArrangement(size));

    /// <summary>
    /// The highest set bit of the 4-bit tsz field is the element size. The bits below it belong to the shift amount.
    /// </summary>
    internal static bool TryGetShiftedElementSize(uint tsz, out uint size)
    {
        size = tsz switch
        {
            0b0000 or 0b0001 => 0,
            <= 0b0011 => 1,
            <= 0b0111 => 2,
            _ => 3,
        };
        return tsz != 0;
    }

    /// <summary>
    /// Left shifts go from 0 to the element size minus 1.
    /// </summary>
    internal static Arm64Operand GetLeftShiftAmount(uint tsz, uint imm3, uint size) => Arm64Operand.FromImmediate((tsz << 3 | imm3) - (8u << (int)size));

    /// <summary>
    /// Right shifts go from 1 to the element size, and are encoded in reverse.
    /// </summary>
    internal static Arm64Operand GetRightShiftAmount(uint tsz, uint imm3, uint size) => Arm64Operand.FromImmediate((16u << (int)size) - (tsz << 3 | imm3));

    private static Arm64Instruction AddSubtract(uint instruction)
    {
        var mnemonic = instruction.GetBits(10, 3) switch
        {
            0b000 => Arm64Mnemonic.ADD,
            0b001 => Arm64Mnemonic.SUB,
            0b100 => Arm64Mnemonic.SQADD,
            0b101 => Arm64Mnemonic.UQADD,
            0b110 => Arm64Mnemonic.SQSUB,
            0b111 => Arm64Mnemonic.UQSUB,
            _ => Arm64Mnemonic.INVALID,
        };

        return ThreeVectors(instruction, mnemonic, instruction.GetBits(22, 2));
    }

    private static Arm64Instruction Multiply(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var mnemonic = instruction.GetBits(10, 3) switch
        {
            0b000 => Arm64Mnemonic.MUL,
            0b001 when size == 0 => Arm64Mnemonic.PMUL,
            0b010 => Arm64Mnemonic.SMULH,
            0b011 => Arm64Mnemonic.UMULH,
            0b100 => Arm64Mnemonic.SQDMULH,
            0b101 => Arm64Mnemonic.SQRDMULH,
            _ => Arm64Mnemonic.INVALID,
        };

        return ThreeVectors(instruction, mnemonic, size);
    }

    private static Arm64Instruction ThreeVectors(uint instruction, Arm64Mnemonic mnemonic, uint size) =>
        Create(mnemonic, GetVector(instruction, 0, size), GetVector(instruction, 5, size), GetVector(instruction, 16, size));

    private static Arm64Instruction Bitwise(uint instruction)
    {
        const uint doubleword = 3;
        var opc = instruction.GetBits(22, 2);

        switch (instruction.GetBits(10, 3))
        {
            case 0b100:
            {
                var mnemonic = opc switch
                {
                    0b00 => Arm64Mnemonic.AND,
                    0b01 => Arm64Mnemonic.ORR,
                    0b10 => Arm64Mnemonic.EOR,
                    _ => Arm64Mnemonic.BIC,
                };
                return ThreeVectors(instruction, mnemonic, doubleword);
            }
            case 0b101:
                return ExclusiveOrAndRotate(instruction);
            case 0b110:
            {
                var mnemonic = opc switch
                {
                    0b00 => Arm64Mnemonic.EOR3,
                    0b01 => Arm64Mnemonic.BCAX,
                    _ => Arm64Mnemonic.INVALID,
                };
                return BitwiseTernary(instruction, mnemonic);
            }
            case 0b111:
            {
                var mnemonic = opc switch
                {
                    0b00 => Arm64Mnemonic.BSL,
                    0b01 => Arm64Mnemonic.BSL1N,
                    0b10 => Arm64Mnemonic.BSL2N,
                    _ => Arm64Mnemonic.NBSL,
                };
                return BitwiseTernary(instruction, mnemonic);
            }
            default:
                return Arm64Instruction.Undefined;
        }

        static Arm64Instruction BitwiseTernary(uint instruction, Arm64Mnemonic mnemonic)
        {
            var destination = GetVector(instruction, 0, doubleword);
            return Create(mnemonic, destination, destination, GetVector(instruction, 16, doubleword), GetVector(instruction, 5, doubleword));
        }
    }

    private static Arm64Instruction ExclusiveOrAndRotate(uint instruction)
    {
        var tsz = GetUnpredicatedTsz(instruction);
        if (!TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        var destination = GetVector(instruction, 0, size);
        return Create(Arm64Mnemonic.XAR, destination, destination, GetVector(instruction, 5, size), GetRightShiftAmount(tsz, instruction.GetBits(16, 3), size));
    }

    private static uint GetUnpredicatedTsz(uint instruction) => instruction.GetBits(22, 2) << 2 | instruction.GetBits(19, 2);

    private static Arm64Instruction Shift(uint instruction)
    {
        var opc = instruction.GetBits(10, 2);
        var mnemonic = opc switch
        {
            0b00 => Arm64Mnemonic.ASR,
            0b01 => Arm64Mnemonic.LSR,
            0b11 => Arm64Mnemonic.LSL,
            _ => Arm64Mnemonic.INVALID,
        };

        if (!instruction.TestBit(12))
        {
            //By the doubleword elements of the last register, so they can't be doublewords themselves
            var wideSize = instruction.GetBits(22, 2);
            if (wideSize == 3)
                return Arm64Instruction.Undefined;

            return Create(mnemonic, GetVector(instruction, 0, wideSize), GetVector(instruction, 5, wideSize), GetVector(instruction, 16, 3));
        }

        var tsz = GetUnpredicatedTsz(instruction);
        if (!TryGetShiftedElementSize(tsz, out var size))
            return Arm64Instruction.Undefined;

        var imm3 = instruction.GetBits(16, 3);
        var amount = opc == 0b11 ? GetLeftShiftAmount(tsz, imm3, size) : GetRightShiftAmount(tsz, imm3, size);
        return Create(mnemonic, GetVector(instruction, 0, size), GetVector(instruction, 5, size), amount);
    }

    private static Arm64Instruction Index(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var first = GetOperand(instruction, 5, size, instruction.TestBit(10));
        var increment = GetOperand(instruction, 16, size, instruction.TestBit(11));
        return Create(Arm64Mnemonic.INDEX, GetVector(instruction, 0, size), first, increment);

        static Arm64Operand GetOperand(uint instruction, int lowestBit, uint size, bool isRegister)
        {
            if (!isRegister)
                return Arm64Operand.FromImmediate(instruction.GetSignedBits(lowestBit, 5));

            return Arm64Operand.FromRegister(size == 3 ? instruction.GetX(lowestBit) : instruction.GetW(lowestBit));
        }
    }

    private static Arm64Instruction VectorLength(uint instruction)
    {
        var isStreaming = instruction.TestBit(11);
        var immediate = Arm64Operand.FromImmediate(instruction.GetSignedBits(5, 6));
        var category = isStreaming ? Arm64MnemonicCategory.ScalableMatrixExtension : Arm64MnemonicCategory.ScalableVectorExtension;

        switch (instruction.GetBits(22, 2))
        {
            case 0b00:
                return AddMultiple(instruction, isStreaming ? Arm64Mnemonic.ADDSVL : Arm64Mnemonic.ADDVL, category, immediate);
            case 0b01:
                return AddMultiple(instruction, isStreaming ? Arm64Mnemonic.ADDSPL : Arm64Mnemonic.ADDPL, category, immediate);
            case 0b10 when instruction.GetBits(16, 5) == 0b11111:
                return new()
                {
                    Mnemonic = isStreaming ? Arm64Mnemonic.RDSVL : Arm64Mnemonic.RDVL,
                    MnemonicCategory = category,
                    Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
                    Op1 = immediate,
                };
            default:
                return Arm64Instruction.Undefined;
        }

        static Arm64Instruction AddMultiple(uint instruction, Arm64Mnemonic mnemonic, Arm64MnemonicCategory category, Arm64Operand immediate) => new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = category,
            Op0 = Arm64Operand.FromRegister(instruction.GetXOrSp(0)),
            Op1 = Arm64Operand.FromRegister(instruction.GetXOrSp(16)),
            Op2 = immediate,
        };
    }

    private static Arm64Instruction VectorAddress(uint instruction)
    {
        var opc = instruction.GetBits(22, 2);
        var amount = (int)instruction.GetBits(10, 2);
        var arrangement = opc == 0b10 ? Arm64ArrangementSpecifier.S : Arm64ArrangementSpecifier.D;

        var result = new Arm64Instruction
        {
            Mnemonic = Arm64Mnemonic.ADR,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), arrangement),
            Op1 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetZ(5),
            MemBaseArrangement = arrangement,
            MemAddendReg = instruction.GetZ(16),
            MemAddendArrangement = arrangement,
            MemExtendOrShiftAmount = amount,
        };

        if (opc == 0b00)
            result.MemExtendType = Arm64ExtendType.SXTW;
        else if (opc == 0b01)
            result.MemExtendType = Arm64ExtendType.UXTW;
        else if (amount != 0)
            result.MemShiftType = Arm64ShiftType.LSL;

        return result;
    }

    private static Arm64Instruction FloatingPointHelpersAndMovePrefix(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opc = instruction.GetBits(16, 5);

        switch (instruction.GetBits(10, 2))
        {
            case 0b00 when size != 0:
                return ThreeVectors(instruction, Arm64Mnemonic.FTSSEL, size);
            case 0b10 when size != 0 && opc == 0:
                return Create(Arm64Mnemonic.FEXPA, GetVector(instruction, 0, size), GetVector(instruction, 5, size));
            case 0b11 when size == 0 && opc == 0:
                return Create(Arm64Mnemonic.MOVPRFX, Arm64Operand.FromRegister(instruction.GetZ(0)), Arm64Operand.FromRegister(instruction.GetZ(5)));
            default:
                return Arm64Instruction.Undefined;
        }
    }
}
