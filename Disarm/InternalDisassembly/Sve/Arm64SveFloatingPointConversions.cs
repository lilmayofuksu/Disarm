namespace Disarm.InternalDisassembly;

internal static partial class Arm64SveFloatingPoint
{
    private static Arm64Instruction MergingUnary(uint instruction) =>
        PredicatedUnary(instruction, instruction.GetBits(16, 5), Arm64PredicateMode.Merging);

    private static Arm64Instruction ZeroingUnary(uint instruction) =>
        PredicatedUnary(instruction, instruction.GetBits(16, 3) << 2 | instruction.GetBits(13, 2), Arm64PredicateMode.Zeroing);

    /// <summary>
    /// The operations with one source. The merging and the zeroing forms have the same opcodes, but in different bits.
    /// </summary>
    private static Arm64Instruction PredicatedUnary(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        var hasSize = instruction.GetBits(22, 2) != 0;
        switch (opcode >> 2)
        {
            case 0b000 or 0b001:
                return hasSize ? RoundToIntegral(instruction, opcode, mode) : Arm64Instruction.Undefined;
            case 0b010:
                return PrecisionConversion(instruction, opcode, mode);
            case 0b011:
                return hasSize ? ReciprocalExponentAndSquareRoot(instruction, opcode, mode) : Arm64Instruction.Undefined;
            case 0b100 or 0b101:
                return hasSize ? IntegerToFloatingPoint(instruction, opcode, mode) : RoundToIntegerSize(instruction, opcode, mode);
            default:
                return hasSize ? FloatingPointToInteger(instruction, opcode, mode) : BaseTwoLogarithm(instruction, opcode, mode);
        }
    }

    private static Arm64Instruction RoundToIntegral(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        var mnemonic = opcode switch
        {
            0b00000 => Arm64Mnemonic.FRINTN,
            0b00001 => Arm64Mnemonic.FRINTP,
            0b00010 => Arm64Mnemonic.FRINTM,
            0b00011 => Arm64Mnemonic.FRINTZ,
            0b00100 => Arm64Mnemonic.FRINTA,
            0b00110 => Arm64Mnemonic.FRINTX,
            0b00111 => Arm64Mnemonic.FRINTI,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return PredicatedUnary(instruction, mnemonic, mode, arrangement, arrangement);
    }

    /// <summary>
    /// Rounds to an integral number that fits in 32 or 64 bits. The element size is in the opcode here.
    /// </summary>
    private static Arm64Instruction RoundToIntegerSize(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        var isExact = opcode.TestBit(0);
        var mnemonic = opcode.TestBit(2)
            ? isExact ? Arm64Mnemonic.FRINT64X : Arm64Mnemonic.FRINT64Z
            : isExact ? Arm64Mnemonic.FRINT32X : Arm64Mnemonic.FRINT32Z;

        var arrangement = opcode.TestBit(1) ? Arm64ArrangementSpecifier.D : Arm64ArrangementSpecifier.S;
        return PredicatedUnary(instruction, mnemonic, mode, arrangement, arrangement);
    }

    private static Arm64Instruction ReciprocalExponentAndSquareRoot(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        if (opcode.TestBit(1))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return PredicatedUnary(instruction, opcode.TestBit(0) ? Arm64Mnemonic.FSQRT : Arm64Mnemonic.FRECPX, mode, arrangement, arrangement);
    }

    //The size field and the low bits of the opcode choose both precisions here
    private static uint GetPrecisions(uint instruction, uint opcode) => instruction.GetBits(22, 2) << 2 | opcode & 0b11;

    private static Arm64Instruction PrecisionConversion(uint instruction, uint opcode, Arm64PredicateMode mode) => GetPrecisions(instruction, opcode) switch
    {
        0b00_10 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTX, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b10_00 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b10_01 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b10_10 => PredicatedUnary(instruction, Arm64Mnemonic.BFCVT, mode, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b11_00 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.D),
        0b11_01 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
        0b11_10 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b11_11 => PredicatedUnary(instruction, Arm64Mnemonic.FCVT, mode, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.S),
        _ => Arm64Instruction.Undefined,
    };

    /// <summary>
    /// Conversions that write or read the odd-numbered elements of the narrower vector.
    /// </summary>
    private static Arm64Instruction OddElementConversion(uint instruction)
    {
        var mode = instruction.TestBit(19) ? Arm64PredicateMode.Merging : Arm64PredicateMode.Zeroing;
        return GetPrecisions(instruction, instruction.GetBits(16, 2)) switch
        {
            0b00_10 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTXNT, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
            0b10_00 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTNT, mode, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
            0b10_01 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTLT, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
            0b10_10 => PredicatedUnary(instruction, Arm64Mnemonic.BFCVTNT, mode, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
            0b11_10 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTNT, mode, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
            0b11_11 => PredicatedUnary(instruction, Arm64Mnemonic.FCVTLT, mode, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.S),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction IntegerToFloatingPoint(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        if (!TryGetIntegerConversionSizes(instruction, opcode, out var floatingPoint, out var integer))
            return Arm64Instruction.Undefined;

        return PredicatedUnary(instruction, opcode.TestBit(0) ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF, mode, floatingPoint, integer);
    }

    private static Arm64Instruction FloatingPointToInteger(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        if (!TryGetIntegerConversionSizes(instruction, opcode, out var floatingPoint, out var integer))
            return Arm64Instruction.Undefined;

        return PredicatedUnary(instruction, opcode.TestBit(0) ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS, mode, integer, floatingPoint);
    }

    private static bool TryGetIntegerConversionSizes(uint instruction, uint opcode, out Arm64ArrangementSpecifier floatingPoint, out Arm64ArrangementSpecifier integer)
    {
        (floatingPoint, integer) = GetPrecisions(instruction, opcode >> 1) switch
        {
            0b01_01 => (Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.H),
            0b01_10 => (Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
            0b01_11 => (Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.D),
            0b10_10 => (Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.S),
            0b11_00 => (Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.S),
            0b11_10 => (Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
            0b11_11 => (Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.D),
            _ => (Arm64ArrangementSpecifier.None, Arm64ArrangementSpecifier.None),
        };

        return floatingPoint != Arm64ArrangementSpecifier.None;
    }

    private static Arm64Instruction BaseTwoLogarithm(uint instruction, uint opcode, Arm64PredicateMode mode)
    {
        //The element size is in the opcode here, one bit lower in the zeroing form
        var isMerging = mode == Arm64PredicateMode.Merging;
        var size = isMerging ? opcode >> 1 & 0b11 : opcode & 0b11;
        var fixedBit = isMerging ? 0 : 2;
        if (size == 0 || opcode.TestBit(fixedBit))
            return Arm64Instruction.Undefined;

        var arrangement = Arm64SveUtils.ToArrangement(size);
        return PredicatedUnary(instruction, Arm64Mnemonic.FLOGB, mode, arrangement, arrangement);
    }

    /// <summary>
    /// Zd, Pg/M or Pg/Z, Zn
    /// </summary>
    private static Arm64Instruction PredicatedUnary(uint instruction, Arm64Mnemonic mnemonic, Arm64PredicateMode mode, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetVector(instruction, 0, destination),
        Op1 = GetGoverningPredicate(instruction, mode),
        Op2 = GetVector(instruction, 5, source),
    };

    private static Arm64Instruction UnpredicatedUnary(uint instruction)
    {
        if (!instruction.TestBit(12))
            return Arm64Instruction.Undefined;

        var hasSize = instruction.GetBits(22, 2) != 0;
        return instruction.GetBits(16, 3) switch
        {
            0b000 or 0b001 when !hasSize => ByteToHalfword(instruction),
            0b010 when !hasSize => NarrowToByte(instruction),
            0b100 when hasSize => WidenInteger(instruction),
            0b101 when hasSize => NarrowToInteger(instruction),
            0b110 when hasSize => Estimate(instruction, Arm64Mnemonic.FRECPE),
            0b111 when hasSize => Estimate(instruction, Arm64Mnemonic.FRSQRTE),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction Estimate(uint instruction, Arm64Mnemonic mnemonic)
    {
        if (instruction.GetBits(10, 2) != 0)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return UnpredicatedUnary(instruction, mnemonic, arrangement, arrangement);
    }

    /// <summary>
    /// Converts the even (or for LT the odd) 8-bit elements, in the first or second of the two formats that FPMR describes.
    /// </summary>
    private static Arm64Instruction ByteToHalfword(uint instruction)
    {
        var isOdd = instruction.TestBit(16);
        var mnemonic = instruction.GetBits(10, 2) switch
        {
            0b00 => isOdd ? Arm64Mnemonic.F1CVTLT : Arm64Mnemonic.F1CVT,
            0b01 => isOdd ? Arm64Mnemonic.F2CVTLT : Arm64Mnemonic.F2CVT,
            0b10 => isOdd ? Arm64Mnemonic.BF1CVTLT : Arm64Mnemonic.BF1CVT,
            _ => isOdd ? Arm64Mnemonic.BF2CVTLT : Arm64Mnemonic.BF2CVT,
        };

        return UnpredicatedUnary(instruction, mnemonic, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B);
    }

    private static Arm64Instruction NarrowToByte(uint instruction) => instruction.GetBits(10, 2) switch
    {
        0b00 => PairNarrowing(instruction, Arm64Mnemonic.FCVTN, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.H),
        0b01 => PairNarrowing(instruction, Arm64Mnemonic.FCVTNB, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.S),
        0b10 => PairNarrowing(instruction, Arm64Mnemonic.BFCVTN, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.H),
        _ => PairNarrowing(instruction, Arm64Mnemonic.FCVTNT, Arm64ArrangementSpecifier.B, Arm64ArrangementSpecifier.S),
    };

    private static Arm64Instruction NarrowToInteger(uint instruction)
    {
        if (instruction.TestBit(11))
            return Arm64Instruction.Undefined;

        var source = GetArrangement(instruction);
        return PairNarrowing(instruction, instruction.TestBit(10) ? Arm64Mnemonic.FCVTZUN : Arm64Mnemonic.FCVTZSN, source - 1, source);
    }

    private static Arm64Instruction WidenInteger(uint instruction)
    {
        var mnemonic = instruction.GetBits(10, 2) switch
        {
            0b00 => Arm64Mnemonic.SCVTF,
            0b01 => Arm64Mnemonic.UCVTF,
            0b10 => Arm64Mnemonic.SCVTFLT,
            _ => Arm64Mnemonic.UCVTFLT,
        };

        var destination = GetArrangement(instruction);
        return UnpredicatedUnary(instruction, mnemonic, destination, destination - 1);
    }

    /// <summary>
    /// Zd, Zn
    /// </summary>
    private static Arm64Instruction UnpredicatedUnary(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetVector(instruction, 0, destination),
        Op1 = GetVector(instruction, 5, source),
    };

    /// <summary>
    /// Zd, { Zn1, Zn2 }
    /// </summary>
    private static Arm64Instruction PairNarrowing(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source)
    {
        //The first register of the pair has an even number
        if (instruction.TestBit(5))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetVector(instruction, 0, destination),
            Op1 = Arm64Operand.FromRegisterList(instruction.GetZ(5), 2, source),
        };
    }
}
