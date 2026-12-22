using System.Globalization;
using System.Text;

namespace Disarm.InternalDisassembly;

/// <summary>
/// Writes instructions in standard ARM syntax.
/// </summary>
internal static class Arm64InstructionFormatter
{
    private const string ElementWidthNames = "bhsdq";

    private static readonly string[] MnemonicNames = CreateLowerCaseNames<Arm64Mnemonic>();
    private static readonly string[] RegisterNames = CreateLowerCaseNames<Arm64Register>();
    //CS and CC go by the names that say how they compare
    private static readonly string[] ConditionNames = { "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv" };
    private static readonly string[] ShiftNames = CreateLowerCaseNames<Arm64ShiftType>();
    private static readonly string[] ExtendNames = CreateLowerCaseNames<Arm64ExtendType>();

    public static string Format(in Arm64Instruction instruction)
    {
        var text = new StringBuilder(48);
        text.Append(MnemonicNames[(int)instruction.Mnemonic]);

        if (instruction.MnemonicConditionCode != Arm64ConditionCode.NONE)
            text.Append('.').Append(ConditionNames[(int)instruction.MnemonicConditionCode]);

        for (var i = 0; i < Arm64Instruction.MaxOperandCount; i++)
        {
            var operand = instruction.GetOperand(i);
            if (operand.Kind == Arm64OperandKind.None)
                break;

            text.Append(i == 0 ? " " : ", ");

            if (operand.Kind == Arm64OperandKind.Memory)
                AppendMemory(text, instruction);
            else if (operand.Kind == Arm64OperandKind.ImmediatePcRelative)
                AppendHexadecimal(text, (ulong)((long)instruction.Address + operand.Immediate));
            else if (operand.Kind == Arm64OperandKind.ImmediatePageRelative)
                AppendHexadecimal(text, (ulong)((long)(instruction.Address & ~0xFFFUL) + operand.Immediate));
            else if (instruction.Mnemonic == Arm64Mnemonic.MOV && operand.Kind == Arm64OperandKind.Immediate && instruction.Op0Reg is (>= Arm64Register.W0 and <= Arm64Register.WZR) or Arm64Register.WSP)
                AppendImmediate(text, (int)operand.Immediate); //What is moved to a 32-bit register is written as a signed number
            else
                AppendOperand(text, operand);
        }

        if (instruction.FinalOpConditionCode != Arm64ConditionCode.NONE)
            text.Append(instruction.Op0Kind == Arm64OperandKind.None ? " " : ", ").Append(ConditionNames[(int)instruction.FinalOpConditionCode]);

        return text.ToString();
    }

    /// <summary>
    /// Writes a single operand. Memory and PC-relative ones need the instruction, so they only show what the operand itself knows.
    /// </summary>
    public static string FormatOperand(in Arm64Operand operand)
    {
        var text = new StringBuilder();
        AppendOperand(text, operand);
        return text.ToString();
    }

    public static string GetRegisterName(Arm64Register register) => RegisterNames[(int)register];

    private static void AppendOperand(StringBuilder text, in Arm64Operand operand)
    {
        switch (operand.Kind)
        {
            case Arm64OperandKind.None:
                return;
            case Arm64OperandKind.Register:
                AppendRegister(text, operand.Register, operand.Arrangement);
                AppendPredicateMode(text, operand.PredicateMode);
                if (operand.IsWriteBack)
                    text.Append('!');
                break;
            case Arm64OperandKind.VectorRegisterElement when operand.VectorElement.Width == Arm64VectorElementWidth.Vector:
                AppendVectorRegister(text, operand.Register, operand.Arrangement);
                if (operand.VectorElement.Index != 0)
                    text.Append('[').Append(operand.VectorElement.Index).Append(", mul vl]");
                break;
            case Arm64OperandKind.VectorRegisterElement:
                AppendVectorRegister(text, operand.Register, operand.Arrangement);
                if (operand.Arrangement == Arm64ArrangementSpecifier.None && operand.VectorElement.Width != Arm64VectorElementWidth.None)
                    text.Append('.').Append(ElementWidthNames[(int)operand.VectorElement.Width]);
                text.Append('[').Append(operand.VectorElement.Index).Append(']');
                break;
            case Arm64OperandKind.RegisterList:
                AppendRegisterList(text, operand);
                break;
            case Arm64OperandKind.IndexedRegisterList:
                AppendRegisterList(text, operand);
                text.Append('[').Append(operand.VectorElement.Index).Append(']');
                break;
            case Arm64OperandKind.Immediate:
                AppendImmediate(text, operand.UnshiftedImmediate);
                break;
            case Arm64OperandKind.ImmediatePcRelative:
            case Arm64OperandKind.ImmediatePageRelative:
                AppendImmediate(text, operand.Immediate);
                break;
            case Arm64OperandKind.NamedImmediate:
                if (operand.ImmediateName is { } name)
                    text.Append(name);
                else
                    AppendImmediate(text, operand.Immediate);
                break;
            case Arm64OperandKind.FloatingPointImmediate:
                AppendFloatingPoint(text, operand.FloatingPointImmediate);
                break;
            case Arm64OperandKind.RegisterIndirect:
                text.Append('[').Append(RegisterNames[(int)operand.Register]).Append(']');
                if (operand.IsWriteBack)
                    text.Append('!');
                break;
            case Arm64OperandKind.Tile:
                AppendTileName(text, operand);
                break;
            case Arm64OperandKind.Slice:
                AppendSlice(text, operand);
                break;
            case Arm64OperandKind.Memory:
                text.Append("[...]");
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(operand), operand.Kind, null);
        }

        if (operand.ExtendType != Arm64ExtendType.NONE)
        {
            text.Append(", ").Append(ExtendNames[(int)operand.ExtendType]);
            if (operand.ShiftAmount != 0)
                text.Append(" #").Append(operand.ShiftAmount);
        }
        else if (operand.ShiftType != Arm64ShiftType.NONE)
            text.Append(", ").Append(ShiftNames[(int)operand.ShiftType]).Append(" #").Append(operand.ShiftAmount);
    }

    private static void AppendRegister(StringBuilder text, Arm64Register register, Arm64ArrangementSpecifier arrangement)
    {
        //A whole vector register goes by its Q name
        if (register is >= Arm64Register.V0 and <= Arm64Register.V31 && arrangement == Arm64ArrangementSpecifier.None)
            text.Append('q').Append(register - Arm64Register.V0);
        else
            text.Append(RegisterNames[(int)register]);

        AppendArrangement(text, arrangement);
    }

    /// <summary>
    /// Writes a register that is part of a list or has an element selected, where vector registers keep their V name.
    /// </summary>
    private static void AppendVectorRegister(StringBuilder text, Arm64Register register, Arm64ArrangementSpecifier arrangement)
    {
        text.Append(RegisterNames[(int)register]);
        AppendArrangement(text, arrangement);
    }

    private static void AppendArrangement(StringBuilder text, Arm64ArrangementSpecifier arrangement)
    {
        if (arrangement != Arm64ArrangementSpecifier.None)
            text.Append('.').Append(arrangement.ToDisassemblyString());
    }

    private static void AppendPredicateMode(StringBuilder text, Arm64PredicateMode mode)
    {
        if (mode == Arm64PredicateMode.Zeroing)
            text.Append("/z");
        else if (mode == Arm64PredicateMode.Merging)
            text.Append("/m");
    }

    private static void AppendRegisterList(StringBuilder text, in Arm64Operand operand)
    {
        var first = GetFirstRegisterOfFile(operand.Register, out var fileSize);
        var number = operand.Register - first;
        var last = number + (operand.RegisterCount - 1) * operand.RegisterStride;
        var isScalable = operand.Register is not (>= Arm64Register.V0 and <= Arm64Register.V31);

        text.Append("{ ");

        //Longer runs of scalable registers are written as a range, as long as they don't wrap around
        if (isScalable && operand.RegisterCount > 2 && operand.RegisterStride == 1 && last < fileSize)
        {
            AppendVectorRegister(text, operand.Register, operand.Arrangement);
            text.Append(" - ");
            AppendVectorRegister(text, first + last, operand.Arrangement);
        }
        else
        {
            for (var i = 0; i < operand.RegisterCount; i++)
            {
                if (i > 0)
                    text.Append(", ");
                AppendVectorRegister(text, first + (number + i * operand.RegisterStride) % fileSize, operand.Arrangement);
            }
        }

        text.Append(" }");
    }

    private static Arm64Register GetFirstRegisterOfFile(Arm64Register register, out int fileSize)
    {
        fileSize = register is >= Arm64Register.P0 and <= Arm64Register.PN15 ? 16 : 32;
        return register switch
        {
            >= Arm64Register.V0 and <= Arm64Register.V31 => Arm64Register.V0,
            >= Arm64Register.Z0 and <= Arm64Register.Z31 => Arm64Register.Z0,
            >= Arm64Register.P0 and <= Arm64Register.P15 => Arm64Register.P0,
            >= Arm64Register.PN0 and <= Arm64Register.PN15 => Arm64Register.PN0,
            _ => register,
        };
    }

    private static void AppendTileName(StringBuilder text, in Arm64Operand operand)
    {
        text.Append(RegisterNames[(int)operand.Register]);
        if (operand.TileNumber is { } number)
            text.Append(number);
        if (operand.SliceDirection != Arm64SliceDirection.None)
            text.Append(operand.SliceDirection == Arm64SliceDirection.Horizontal ? 'h' : 'v');
        AppendArrangement(text, operand.Arrangement);
    }

    private static void AppendSlice(StringBuilder text, in Arm64Operand operand)
    {
        //A register count puts the slice in braces, as loads and stores have it
        if (operand.RegisterCount != 0)
            text.Append('{');

        AppendTileName(text, operand);
        text.Append('[').Append(RegisterNames[(int)operand.IndexRegister]).Append(", ").Append(operand.Immediate);
        if (operand.SliceCount > 1)
            text.Append(':').Append(operand.Immediate + operand.SliceCount - 1);
        if (operand.VectorGroupSize != 0)
            text.Append(", vgx").Append(operand.VectorGroupSize);
        text.Append(']');

        if (operand.RegisterCount != 0)
            text.Append('}');
    }

    private static void AppendMemory(StringBuilder text, in Arm64Instruction instruction)
    {
        text.Append('[');
        AppendRegister(text, instruction.MemBase, instruction.MemBaseArrangement);

        if (instruction.MemIndexMode == Arm64MemoryIndexMode.PostIndex)
        {
            text.Append("], ");
            if (instruction.MemAddendReg != Arm64Register.INVALID)
                text.Append(RegisterNames[(int)instruction.MemAddendReg]);
            else
                AppendImmediate(text, instruction.MemOffset);
            return;
        }

        if (instruction.MemAddendReg != Arm64Register.INVALID)
        {
            text.Append(", ");
            AppendRegister(text, instruction.MemAddendReg, instruction.MemAddendArrangement);

            if (instruction.MemExtendType != Arm64ExtendType.NONE)
            {
                text.Append(", ").Append(ExtendNames[(int)instruction.MemExtendType]);
                if (instruction.MemExtendOrShiftAmount != 0 || instruction.MemHasExplicitExtendAmount)
                    text.Append(" #").Append(instruction.MemExtendOrShiftAmount);
            }
            else if (instruction.MemShiftType != Arm64ShiftType.NONE)
            {
                //explicit shifts always print their amount, an lsl #0 is a distinct encoding from no shift at all
                text.Append(", ").Append(ShiftNames[(int)instruction.MemShiftType]).Append(" #").Append(instruction.MemExtendOrShiftAmount);
            }
        }
        else if (instruction.MemOffset != 0 || instruction.MemIndexMode == Arm64MemoryIndexMode.PreIndex)
        {
            text.Append(", ");
            AppendImmediate(text, instruction.MemOffset);
            if (instruction.MemOffsetIsMultipliedByVectorLength)
                text.Append(", mul vl");
        }

        text.Append(']');
        if (instruction.MemIndexMode == Arm64MemoryIndexMode.PreIndex)
            text.Append('!');
    }

    private static void AppendImmediate(StringBuilder text, long value)
    {
        text.Append('#');

        //Only small negative numbers are written with a sign, others are bit patterns.
        //The sign is written here because the one numbers format with depends on the culture.
        if (value is < 0 and >= int.MinValue)
        {
            text.Append('-');
            value = -value;
        }

        if (value is >= 0 and < 10)
            text.Append(value);
        else
            AppendHexadecimal(text, (ulong)value);
    }

    private static void AppendHexadecimal(StringBuilder text, ulong value) => text.Append("0x").Append(value.ToString("x", CultureInfo.InvariantCulture));

    private static void AppendFloatingPoint(StringBuilder text, double value)
    {
        var number = value.ToString("R", CultureInfo.InvariantCulture);
        text.Append('#').Append(number);
        if (number.IndexOfAny(new[] { '.', 'E', 'N', 'I' }) < 0)
            text.Append(".0");
    }

    /// <summary>
    /// Returns the names in the order of their values, which start at 0 and have no gaps.
    /// </summary>
    private static string[] CreateLowerCaseNames<T>() where T : struct, Enum
    {
        //Not Enum.GetValues: it creates an array of the enum by reflection, which fails when compiled ahead of time
        var names = Enum.GetNames(typeof(T));
        for (var i = 0; i < names.Length; i++)
            names[i] = names[i].ToLowerInvariant();
        return names;
    }
}
