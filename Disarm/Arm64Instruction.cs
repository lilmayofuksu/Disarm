using System.Globalization;
using Disarm.InternalDisassembly;

namespace Disarm;

public struct Arm64Instruction
{
    //Like in Arm64Operand, values that mean "none" are stored so that a default instruction is an empty one.
    private const byte NoCondition = (byte)Arm64ConditionCode.NONE;
    private const byte NoShift = (byte)Arm64ShiftType.NONE;
    private const byte NoExtend = (byte)Arm64ExtendType.NONE;

    public const int MaxOperandCount = 6;

    private Arm64Operand _op0;
    private Arm64Operand _op1;
    private Arm64Operand _op2;
    private Arm64Operand _op3;
    private Arm64Operand _op4;
    private Arm64Operand _op5;
    private long _memOffset;
    private ushort _mnemonic;
    private ushort _memBase;
    private ushort _memAddendReg;
    private byte _category;
    private byte _mnemonicConditionCode;
    private byte _finalOpConditionCode;
    private byte _memIndexMode;
    private byte _memExtendType;
    private byte _memShiftType;
    private byte _memExtendOrShiftAmount;
    private byte _memBaseArrangement;
    private byte _memAddendArrangement;

    public ulong Address { readonly get; internal set; }
    public Arm64Mnemonic Mnemonic { readonly get => (Arm64Mnemonic)_mnemonic; internal set => _mnemonic = (ushort)value; }
    public Arm64MnemonicCategory MnemonicCategory { readonly get => (Arm64MnemonicCategory)_category; internal set => _category = (byte)value; }

    /// <summary>
    /// The condition of a conditional branch. B and BC test the flags for it, and are written with it as a suffix (B.EQ). The compare and branch
    /// instructions have it in their name already (CBEQ, CBBEQ and CBHEQ), and compare their first two operands for it without using the flags.
    /// </summary>
    public Arm64ConditionCode MnemonicConditionCode { readonly get => (Arm64ConditionCode)(_mnemonicConditionCode ^ NoCondition); internal set => _mnemonicConditionCode = (byte)((byte)value ^ NoCondition); }

    public Arm64Operand Op0 { readonly get => _op0; internal set => _op0 = value; }
    public Arm64Operand Op1 { readonly get => _op1; internal set => _op1 = value; }
    public Arm64Operand Op2 { readonly get => _op2; internal set => _op2 = value; }
    public Arm64Operand Op3 { readonly get => _op3; internal set => _op3 = value; }
    public Arm64Operand Op4 { readonly get => _op4; internal set => _op4 = value; }
    public Arm64Operand Op5 { readonly get => _op5; internal set => _op5 = value; }

    public Arm64OperandKind Op0Kind { readonly get => _op0.Kind; internal set => _op0.Kind = value; }
    public Arm64OperandKind Op1Kind { readonly get => _op1.Kind; internal set => _op1.Kind = value; }
    public Arm64OperandKind Op2Kind { readonly get => _op2.Kind; internal set => _op2.Kind = value; }
    public Arm64OperandKind Op3Kind { readonly get => _op3.Kind; internal set => _op3.Kind = value; }
    public Arm64OperandKind Op4Kind { readonly get => _op4.Kind; internal set => _op4.Kind = value; }
    public Arm64OperandKind Op5Kind { readonly get => _op5.Kind; internal set => _op5.Kind = value; }

    public Arm64Register Op0Reg { readonly get => _op0.Register; internal set => _op0.Register = value; }
    public Arm64Register Op1Reg { readonly get => _op1.Register; internal set => _op1.Register = value; }
    public Arm64Register Op2Reg { readonly get => _op2.Register; internal set => _op2.Register = value; }
    public Arm64Register Op3Reg { readonly get => _op3.Register; internal set => _op3.Register = value; }
    public Arm64Register Op4Reg { readonly get => _op4.Register; internal set => _op4.Register = value; }
    public Arm64Register Op5Reg { readonly get => _op5.Register; internal set => _op5.Register = value; }

    public Arm64VectorElement Op0VectorElement { readonly get => _op0.VectorElement; internal set => _op0.VectorElement = value; }
    public Arm64VectorElement Op1VectorElement { readonly get => _op1.VectorElement; internal set => _op1.VectorElement = value; }
    public Arm64VectorElement Op2VectorElement { readonly get => _op2.VectorElement; internal set => _op2.VectorElement = value; }
    public Arm64VectorElement Op3VectorElement { readonly get => _op3.VectorElement; internal set => _op3.VectorElement = value; }
    public Arm64VectorElement Op4VectorElement { readonly get => _op4.VectorElement; internal set => _op4.VectorElement = value; }
    public Arm64VectorElement Op5VectorElement { readonly get => _op5.VectorElement; internal set => _op5.VectorElement = value; }

    public long Op0Imm { readonly get => _op0.Immediate; internal set => _op0.Immediate = value; }
    public long Op1Imm { readonly get => _op1.Immediate; internal set => _op1.Immediate = value; }
    public long Op2Imm { readonly get => _op2.Immediate; internal set => _op2.Immediate = value; }
    public long Op3Imm { readonly get => _op3.Immediate; internal set => _op3.Immediate = value; }
    public long Op4Imm { readonly get => _op4.Immediate; internal set => _op4.Immediate = value; }
    public long Op5Imm { readonly get => _op5.Immediate; internal set => _op5.Immediate = value; }

    public double Op0FpImm { readonly get => _op0.FloatingPointImmediate; internal set => _op0.FloatingPointImmediate = value; }
    public double Op1FpImm { readonly get => _op1.FloatingPointImmediate; internal set => _op1.FloatingPointImmediate = value; }
    public double Op2FpImm { readonly get => _op2.FloatingPointImmediate; internal set => _op2.FloatingPointImmediate = value; }
    public double Op3FpImm { readonly get => _op3.FloatingPointImmediate; internal set => _op3.FloatingPointImmediate = value; }
    public double Op4FpImm { readonly get => _op4.FloatingPointImmediate; internal set => _op4.FloatingPointImmediate = value; }
    public double Op5FpImm { readonly get => _op5.FloatingPointImmediate; internal set => _op5.FloatingPointImmediate = value; }

    public Arm64ArrangementSpecifier Op0Arrangement { readonly get => _op0.Arrangement; internal set => _op0.Arrangement = value; }
    public Arm64ArrangementSpecifier Op1Arrangement { readonly get => _op1.Arrangement; internal set => _op1.Arrangement = value; }
    public Arm64ArrangementSpecifier Op2Arrangement { readonly get => _op2.Arrangement; internal set => _op2.Arrangement = value; }
    public Arm64ArrangementSpecifier Op3Arrangement { readonly get => _op3.Arrangement; internal set => _op3.Arrangement = value; }
    public Arm64ArrangementSpecifier Op4Arrangement { readonly get => _op4.Arrangement; internal set => _op4.Arrangement = value; }
    public Arm64ArrangementSpecifier Op5Arrangement { readonly get => _op5.Arrangement; internal set => _op5.Arrangement = value; }

    public Arm64ShiftType Op0ShiftType { readonly get => _op0.ShiftType; internal set => _op0.ShiftType = value; }
    public Arm64ShiftType Op1ShiftType { readonly get => _op1.ShiftType; internal set => _op1.ShiftType = value; }
    public Arm64ShiftType Op2ShiftType { readonly get => _op2.ShiftType; internal set => _op2.ShiftType = value; }
    public Arm64ShiftType Op3ShiftType { readonly get => _op3.ShiftType; internal set => _op3.ShiftType = value; }
    public Arm64ShiftType Op4ShiftType { readonly get => _op4.ShiftType; internal set => _op4.ShiftType = value; }
    public Arm64ShiftType Op5ShiftType { readonly get => _op5.ShiftType; internal set => _op5.ShiftType = value; }

    public int Op0ShiftAmount { readonly get => _op0.ShiftAmount; internal set => _op0.ShiftAmount = value; }
    public int Op1ShiftAmount { readonly get => _op1.ShiftAmount; internal set => _op1.ShiftAmount = value; }
    public int Op2ShiftAmount { readonly get => _op2.ShiftAmount; internal set => _op2.ShiftAmount = value; }
    public int Op3ShiftAmount { readonly get => _op3.ShiftAmount; internal set => _op3.ShiftAmount = value; }
    public int Op4ShiftAmount { readonly get => _op4.ShiftAmount; internal set => _op4.ShiftAmount = value; }
    public int Op5ShiftAmount { readonly get => _op5.ShiftAmount; internal set => _op5.ShiftAmount = value; }

    public Arm64ExtendType Op0ExtendType { readonly get => _op0.ExtendType; internal set => _op0.ExtendType = value; }
    public Arm64ExtendType Op1ExtendType { readonly get => _op1.ExtendType; internal set => _op1.ExtendType = value; }
    public Arm64ExtendType Op2ExtendType { readonly get => _op2.ExtendType; internal set => _op2.ExtendType = value; }
    public Arm64ExtendType Op3ExtendType { readonly get => _op3.ExtendType; internal set => _op3.ExtendType = value; }
    public Arm64ExtendType Op4ExtendType { readonly get => _op4.ExtendType; internal set => _op4.ExtendType = value; }
    public Arm64ExtendType Op5ExtendType { readonly get => _op5.ExtendType; internal set => _op5.ExtendType = value; }

    /// <summary>
    /// The register the address of a <see cref="Arm64OperandKind.Memory"/> operand starts from. SP rather than XZR, which can't be one.
    /// </summary>
    public Arm64Register MemBase { readonly get => (Arm64Register)_memBase; internal set => _memBase = (ushort)(value == Arm64Register.XZR ? Arm64Register.SP : value); }
    public Arm64ArrangementSpecifier MemBaseArrangement { readonly get => (Arm64ArrangementSpecifier)_memBaseArrangement; internal set => _memBaseArrangement = (byte)value; }
    public Arm64Register MemAddendReg { readonly get => (Arm64Register)_memAddendReg; internal set => _memAddendReg = (ushort)value; }
    public Arm64ArrangementSpecifier MemAddendArrangement { readonly get => (Arm64ArrangementSpecifier)_memAddendArrangement; internal set => _memAddendArrangement = (byte)value; }
    public Arm64MemoryIndexMode MemIndexMode { readonly get => (Arm64MemoryIndexMode)(_memIndexMode ^ (byte)Arm64MemoryIndexMode.Offset); internal set => _memIndexMode = (byte)((byte)value ^ (byte)Arm64MemoryIndexMode.Offset); }
    public readonly bool MemIsPreIndexed => MemIndexMode == Arm64MemoryIndexMode.PreIndex;
    public long MemOffset { readonly get => _memOffset; internal set => _memOffset = value; }

    /// <summary>
    /// True when <see cref="MemOffset"/> counts units that depend on the vector length instead of bytes (MUL VL). A unit is what one register
    /// of the instruction takes in memory: a vector, a predicate register, or less than a vector when its elements are smaller in memory than
    /// in the register (LD1B { Z1.H }).
    /// </summary>
    public bool MemOffsetIsMultipliedByVectorLength { readonly get; internal set; }
    public Arm64ExtendType MemExtendType { readonly get => (Arm64ExtendType)(_memExtendType ^ NoExtend); internal set => _memExtendType = (byte)((byte)value ^ NoExtend); }
    public Arm64ShiftType MemShiftType { readonly get => (Arm64ShiftType)(_memShiftType ^ NoShift); internal set => _memShiftType = (byte)((byte)value ^ NoShift); }
    public int MemExtendOrShiftAmount { readonly get => _memExtendOrShiftAmount; internal set => _memExtendOrShiftAmount = (byte)value; }

    /// <summary>
    /// True when an extension by 0 was encoded with its amount (UXTW #0), which is a different encoding from one without.
    /// </summary>
    public bool MemHasExplicitExtendAmount { readonly get; internal set; }

    /// <summary>
    /// The condition a conditional select, compare or increment ends with.
    /// </summary>
    public Arm64ConditionCode FinalOpConditionCode { readonly get => (Arm64ConditionCode)(_finalOpConditionCode ^ NoCondition); internal set => _finalOpConditionCode = (byte)((byte)value ^ NoCondition); }

    /// <summary>
    /// Whether this is B.cond or BC.cond, rather than a branch that compares its operands.
    /// </summary>
    internal readonly bool HasFlagsConditionInMnemonic => MnemonicConditionCode != Arm64ConditionCode.NONE && Mnemonic is Arm64Mnemonic.B or Arm64Mnemonic.BC;

    /// <summary>
    /// The number of operands. They always fill the first slots.
    /// </summary>
    public readonly int OperandCount
    {
        get
        {
            for (var i = 0; i < MaxOperandCount; i++)
            {
                if (GetOperand(i).Kind == Arm64OperandKind.None)
                    return i;
            }

            return MaxOperandCount;
        }
    }

    public readonly Arm64Operand GetOperand(int index) => index switch
    {
        0 => _op0,
        1 => _op1,
        2 => _op2,
        3 => _op3,
        4 => _op4,
        5 => _op5,
        _ => throw new ArgumentOutOfRangeException(nameof(index), index, null),
    };

    /// <summary>
    /// The address a direct branch goes to when it's taken.
    /// </summary>
    public readonly ulong BranchTarget => Mnemonic switch
    {
        Arm64Mnemonic.B or Arm64Mnemonic.BL or Arm64Mnemonic.BC => Op0PcRelImm,
        Arm64Mnemonic.CBZ or Arm64Mnemonic.CBNZ => Op1PcRelImm,
        Arm64Mnemonic.TBZ or Arm64Mnemonic.TBNZ => Op2PcRelImm,
        //CBEQ, CBBEQ, CBHEQ and the same for the other conditions
        >= Arm64Mnemonic.CBBEQ and <= Arm64Mnemonic.CBNE => Op2PcRelImm,
        _ => throw new("Branch target not available for this instruction, must be a B, BL, BC, CBZ, CBNZ, TBZ or TBNZ, or a compare and branch like CBEQ"),
    };

    public readonly ulong Op0PcRelImm => ResolvePcRelative(0);
    public readonly ulong Op1PcRelImm => ResolvePcRelative(1);
    public readonly ulong Op2PcRelImm => ResolvePcRelative(2);

    /// <summary>
    /// Decoders return this for encodings that aren't allocated. It costs nothing, unlike an exception, and the caller decides what to do about it.
    /// </summary>
    internal static Arm64Instruction Undefined => default;

    /// <summary>
    /// The registers whose values the instruction uses, including those that aren't operands: the flags for a conditional branch, SP for PACIASP, X30 for RET.
    /// <br/>
    /// A register that is only partly written keeps the rest of its value, so it counts as read too. Smaller views of a register don't:
    /// writing W0 or S0 sets the rest of X0 or V0 to zero.
    /// </summary>
    public readonly Arm64RegisterSet GetReadRegisters() => Arm64RegisterAccess.GetRegisters(this, Arm64OperandAccess.Read);

    /// <summary>
    /// The registers the instruction changes, including those that aren't operands: the flags for a comparison, X30 for BL, the base of an address with writeback.
    /// <br/>
    /// Calls and exceptions only have what the instruction itself does. Side effects of system instructions on other registers aren't included,
    /// such as entering streaming mode, which clears the vector and predicate registers.
    /// </summary>
    public readonly Arm64RegisterSet GetWrittenRegisters() => Arm64RegisterAccess.GetRegisters(this, Arm64OperandAccess.Write);

    /// <summary>
    /// What the instruction does with an operand, <see cref="Arm64OperandAccess.None"/> for constants and empty slots.
    /// <br/>
    /// For a <see cref="Arm64OperandKind.Memory"/> or <see cref="Arm64OperandKind.RegisterIndirect"/> operand this is about the memory.
    /// The registers in its address are in <see cref="GetReadRegisters"/>, and with writeback also in <see cref="GetWrittenRegisters"/>.
    /// </summary>
    public readonly Arm64OperandAccess GetOperandAccess(int index) => Arm64RegisterAccess.GetOperandAccess(this, index);

    /// <summary>
    /// The instruction in standard ARM syntax, without its address.
    /// </summary>
    public readonly string ToAssemblyString() => Arm64InstructionFormatter.Format(this);

    public override readonly string ToString() => "0x" + Address.ToString("X8", CultureInfo.InvariantCulture) + " " + ToAssemblyString();

    private readonly ulong ResolvePcRelative(int index)
    {
        var operand = GetOperand(index);

        //Casting is a bit weird here because we want to return an unsigned long (can't jump to negative), but the immediate needs to be signed.
        return operand.Kind switch
        {
            Arm64OperandKind.ImmediatePcRelative => (ulong)((long)Address + operand.Immediate),
            Arm64OperandKind.ImmediatePageRelative => (ulong)((long)(Address & ~0xFFFUL) + operand.Immediate),
            _ => throw new($"Operand {index} is not a PC-relative immediate"),
        };
    }
}
