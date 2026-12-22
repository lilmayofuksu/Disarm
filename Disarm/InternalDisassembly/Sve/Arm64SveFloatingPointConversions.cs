namespace Disarm.InternalDisassembly;

internal static partial class Arm64SveFloatingPoint
{
    private static Arm64Instruction RoundingAndConversion(uint instruction)
    {
        switch (instruction.GetBits(19, 2))
        {
            case 0b00:
                return RoundToIntegral(instruction);
            case 0b01:
                return instruction.TestBit(18) ? ReciprocalExponentAndSquareRoot(instruction) : PrecisionConversion(instruction);
            case 0b10:
                return IntegerToFloatingPoint(instruction);
            default:
                return IsBrainFloat(instruction) ? BaseTwoLogarithm(instruction) : FloatingPointToInteger(instruction);
        }
    }

    private static Arm64Instruction RoundToIntegral(uint instruction)
    {
        var mnemonic = instruction.GetBits(16, 3) switch
        {
            0b000 => Arm64Mnemonic.FRINTN,
            0b001 => Arm64Mnemonic.FRINTP,
            0b010 => Arm64Mnemonic.FRINTM,
            0b011 => Arm64Mnemonic.FRINTZ,
            0b100 => Arm64Mnemonic.FRINTA,
            0b110 => Arm64Mnemonic.FRINTX,
            0b111 => Arm64Mnemonic.FRINTI,
            _ => Arm64Mnemonic.INVALID,
        };

        if (IsBrainFloat(instruction) || mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return MergingUnary(instruction, mnemonic, arrangement, arrangement);
    }

    private static Arm64Instruction ReciprocalExponentAndSquareRoot(uint instruction)
    {
        if (IsBrainFloat(instruction) || instruction.TestBit(17))
            return Arm64Instruction.Undefined;

        var arrangement = GetArrangement(instruction);
        return MergingUnary(instruction, instruction.TestBit(16) ? Arm64Mnemonic.FSQRT : Arm64Mnemonic.FRECPX, arrangement, arrangement);
    }

    //The size field and bits 16 and 17 choose both precisions here
    private static uint GetPrecisions(uint instruction) => instruction.GetBits(22, 2) << 2 | instruction.GetBits(16, 2);

    private static Arm64Instruction PrecisionConversion(uint instruction) => GetPrecisions(instruction) switch
    {
        0b00_10 => MergingUnary(instruction, Arm64Mnemonic.FCVTX, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b10_00 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b10_01 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b10_10 => MergingUnary(instruction, Arm64Mnemonic.BFCVT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b11_00 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.D),
        0b11_01 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.H),
        0b11_10 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b11_11 => MergingUnary(instruction, Arm64Mnemonic.FCVT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.S),
        _ => Arm64Instruction.Undefined,
    };

    /// <summary>
    /// Conversions that write or read the odd-numbered elements of the narrower vector.
    /// </summary>
    private static Arm64Instruction OddElementConversion(uint instruction) => GetPrecisions(instruction) switch
    {
        0b00_10 => MergingUnary(instruction, Arm64Mnemonic.FCVTXNT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b10_00 => MergingUnary(instruction, Arm64Mnemonic.FCVTNT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b10_01 => MergingUnary(instruction, Arm64Mnemonic.FCVTLT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.H),
        0b10_10 => MergingUnary(instruction, Arm64Mnemonic.BFCVTNT, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.S),
        0b11_10 => MergingUnary(instruction, Arm64Mnemonic.FCVTNT, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.D),
        0b11_11 => MergingUnary(instruction, Arm64Mnemonic.FCVTLT, Arm64ArrangementSpecifier.D, Arm64ArrangementSpecifier.S),
        _ => Arm64Instruction.Undefined,
    };

    private static Arm64Instruction IntegerToFloatingPoint(uint instruction)
    {
        if (!TryGetIntegerConversionSizes(instruction, out var floatingPoint, out var integer))
            return Arm64Instruction.Undefined;

        return MergingUnary(instruction, instruction.TestBit(16) ? Arm64Mnemonic.UCVTF : Arm64Mnemonic.SCVTF, floatingPoint, integer);
    }

    private static Arm64Instruction FloatingPointToInteger(uint instruction)
    {
        if (!TryGetIntegerConversionSizes(instruction, out var floatingPoint, out var integer))
            return Arm64Instruction.Undefined;

        return MergingUnary(instruction, instruction.TestBit(16) ? Arm64Mnemonic.FCVTZU : Arm64Mnemonic.FCVTZS, integer, floatingPoint);
    }

    private static bool TryGetIntegerConversionSizes(uint instruction, out Arm64ArrangementSpecifier floatingPoint, out Arm64ArrangementSpecifier integer)
    {
        (floatingPoint, integer) = (instruction.GetBits(22, 2) << 2 | instruction.GetBits(17, 2)) switch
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

    private static Arm64Instruction BaseTwoLogarithm(uint instruction)
    {
        //The element size is at bit 17 instead of its usual place
        var size = instruction.GetBits(17, 2);
        if (size == 0 || instruction.TestBit(16))
            return Arm64Instruction.Undefined;

        var arrangement = Arm64SveUtils.ToArrangement(size);
        return MergingUnary(instruction, Arm64Mnemonic.FLOGB, arrangement, arrangement);
    }

    /// <summary>
    /// Zd, Pg/M, Zn
    /// </summary>
    private static Arm64Instruction MergingUnary(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier destination, Arm64ArrangementSpecifier source) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
        Op0 = GetVector(instruction, 0, destination),
        Op1 = GetGoverningPredicate(instruction, Arm64PredicateMode.Merging),
        Op2 = GetVector(instruction, 5, source),
    };
}
