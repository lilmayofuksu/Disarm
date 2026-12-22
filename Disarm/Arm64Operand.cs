using Disarm.InternalDisassembly;

namespace Disarm;

/// <summary>
/// A single operand of an <see cref="Arm64Instruction"/>. <see cref="Kind"/> decides which of the other properties are meaningful.
/// </summary>
public struct Arm64Operand
{
    //The NONE members of these enums aren't zero, so they're stored xored with it. That way a default operand is an empty one.
    private const byte NoShift = (byte)Arm64ShiftType.NONE;
    private const byte NoExtend = (byte)Arm64ExtendType.NONE;
    private const byte NoElementWidth = (byte)Arm64VectorElementWidth.None;

    private long _value;
    private ushort _register;
    private ushort _indexRegister;
    private byte _kind;
    private byte _arrangement;
    private byte _elementWidth;
    private byte _elementIndex;
    private byte _shiftType;
    private byte _extendType;
    private byte _shiftAmount;
    private byte _registerCount;
    private byte _registerStride;
    private byte _predicateMode;
    private byte _nameKind;
    private byte _tileNumber;
    private byte _sliceDirection;
    private byte _sliceCount;
    private byte _vectorGroupSize;
    private bool _isWriteBack;

    public Arm64OperandKind Kind { readonly get => (Arm64OperandKind)_kind; internal set => _kind = (byte)value; }

    /// <summary>
    /// The register, the first register of a list, or ZA for a tile or a slice of one.
    /// </summary>
    public Arm64Register Register { readonly get => (Arm64Register)_register; internal set => _register = (ushort)value; }

    /// <summary>
    /// How the register is divided into elements (e.g. the 4S in V0.4S, or the S in Z0.S).
    /// </summary>
    public Arm64ArrangementSpecifier Arrangement { readonly get => (Arm64ArrangementSpecifier)_arrangement; internal set => _arrangement = (byte)value; }

    /// <summary>
    /// The element that is accessed, for a <see cref="Arm64OperandKind.VectorRegisterElement"/> or an <see cref="Arm64OperandKind.IndexedRegisterList"/>.
    /// <br/>
    /// For a dot product (V0.4B[1]) this is the group of elements that is taken at a time, and for FCMLA the index counts pairs, the real and the imaginary part.
    /// </summary>
    public Arm64VectorElement VectorElement
    {
        readonly get => new(_elementWidth == 0 ? GetElementWidthOfArrangement() : (Arm64VectorElementWidth)(_elementWidth ^ NoElementWidth), _elementIndex);
        internal set
        {
            _elementWidth = (byte)((byte)value.Width ^ NoElementWidth);
            _elementIndex = (byte)value.Index;
        }
    }

    /// <summary>
    /// The value of an immediate, or the offset of a <see cref="Arm64OperandKind.Slice"/>. An immediate with a shift has it applied already: this is 0x1000 for #1, LSL #12. For a <see cref="Arm64OperandKind.FloatingPointImmediate"/> these are the bits of its value as a double.
    /// </summary>
    public long Immediate { readonly get => _value; internal set => _value = value; }

    /// <summary>
    /// <see cref="Immediate"/> as it's written, before its shift is applied (e.g. 1 for #1, LSL #12).
    /// </summary>
    public readonly long UnshiftedImmediate => ShiftType is Arm64ShiftType.LSL or Arm64ShiftType.MSL ? (long)((ulong)_value >> _shiftAmount) : _value;

    /// <summary>
    /// The value of a <see cref="Arm64OperandKind.FloatingPointImmediate"/>, NaN for any other kind.
    /// </summary>
    public double FloatingPointImmediate
    {
        readonly get => Kind == Arm64OperandKind.FloatingPointImmediate ? BitConverter.Int64BitsToDouble(_value) : double.NaN;
        internal set => _value = BitConverter.DoubleToInt64Bits(value);
    }

    /// <summary>
    /// The shift of this operand, by <see cref="ShiftAmount"/>.
    /// </summary>
    public Arm64ShiftType ShiftType { readonly get => (Arm64ShiftType)(_shiftType ^ NoShift); internal set => _shiftType = (byte)((byte)value ^ NoShift); }

    /// <summary>
    /// The extension applied to this register before it's shifted left by <see cref="ShiftAmount"/>.
    /// </summary>
    public Arm64ExtendType ExtendType { readonly get => (Arm64ExtendType)(_extendType ^ NoExtend); internal set => _extendType = (byte)((byte)value ^ NoExtend); }

    /// <summary>
    /// The amount that goes with <see cref="ShiftType"/> or <see cref="ExtendType"/>.
    /// </summary>
    public int ShiftAmount { readonly get => _shiftAmount; internal set => _shiftAmount = (byte)value; }

    /// <summary>
    /// The number of registers in a <see cref="Arm64OperandKind.RegisterList"/> or <see cref="Arm64OperandKind.IndexedRegisterList"/>, or 1 for a <see cref="Arm64OperandKind.Slice"/> that is written as a list.
    /// </summary>
    public int RegisterCount { readonly get => _registerCount; internal set => _registerCount = (byte)value; }

    /// <summary>
    /// The distance between two registers of a <see cref="Arm64OperandKind.RegisterList"/>. Register numbers wrap around after the last one.
    /// </summary>
    public int RegisterStride { readonly get => _registerStride; internal set => _registerStride = (byte)value; }

    /// <summary>
    /// What happens to the elements that a governing predicate register leaves inactive.
    /// </summary>
    public Arm64PredicateMode PredicateMode { readonly get => (Arm64PredicateMode)_predicateMode; internal set => _predicateMode = (byte)value; }

    /// <summary>
    /// What the value of a <see cref="Arm64OperandKind.NamedImmediate"/> stands for.
    /// </summary>
    public Arm64NamedImmediateKind NamedImmediateKind { readonly get => (Arm64NamedImmediateKind)_nameKind; internal set => _nameKind = (byte)value; }

    /// <summary>
    /// The architectural name of a <see cref="Arm64OperandKind.NamedImmediate"/>, or null when its value has none.
    /// </summary>
    public readonly string? ImmediateName => Kind == Arm64OperandKind.NamedImmediate ? Arm64OperandNames.Resolve(NamedImmediateKind, _value) : null;

    /// <summary>
    /// The number of the ZA tile, or null when the operand is all of ZA.
    /// </summary>
    public int? TileNumber { readonly get => _tileNumber == 0 ? null : _tileNumber - 1; internal set => _tileNumber = (byte)(value + 1 ?? 0); }

    /// <summary>
    /// Whether a <see cref="Arm64OperandKind.Slice"/> of a ZA tile is made of rows or columns.
    /// </summary>
    public Arm64SliceDirection SliceDirection { readonly get => (Arm64SliceDirection)_sliceDirection; internal set => _sliceDirection = (byte)value; }

    /// <summary>
    /// The register that selects a <see cref="Arm64OperandKind.Slice"/>, added to its <see cref="Immediate"/>.
    /// </summary>
    public Arm64Register IndexRegister { readonly get => (Arm64Register)_indexRegister; internal set => _indexRegister = (ushort)value; }

    /// <summary>
    /// The number of consecutive slices from <see cref="Immediate"/> on, 0 or 1 for a single one.
    /// </summary>
    public int SliceCount { readonly get => _sliceCount; internal set => _sliceCount = (byte)value; }

    /// <summary>
    /// The size of the vector group (the 2 in VGX2), or 0 when there is none.
    /// </summary>
    public int VectorGroupSize { readonly get => _vectorGroupSize; internal set => _vectorGroupSize = (byte)value; }

    /// <summary>
    /// True when the instruction also updates the register (e.g. [X0]! or X2! in the memory copy instructions).
    /// </summary>
    public bool IsWriteBack { readonly get => _isWriteBack; internal set => _isWriteBack = value; }

    internal static Arm64Operand FromRegister(Arm64Register register, Arm64ArrangementSpecifier arrangement = Arm64ArrangementSpecifier.None) => new()
    {
        Kind = Arm64OperandKind.Register,
        Register = register,
        Arrangement = arrangement,
    };

    internal static Arm64Operand FromShiftedRegister(Arm64Register register, Arm64ShiftType shiftType, int amount) => new()
    {
        Kind = Arm64OperandKind.Register,
        Register = register,
        ShiftType = shiftType,
        ShiftAmount = amount,
    };

    internal static Arm64Operand FromExtendedRegister(Arm64Register register, Arm64ExtendType extendType, int amount) => new()
    {
        Kind = Arm64OperandKind.Register,
        Register = register,
        ExtendType = extendType,
        ShiftAmount = amount,
    };

    internal static Arm64Operand FromPredicate(Arm64Register register, Arm64PredicateMode mode) => new()
    {
        Kind = Arm64OperandKind.Register,
        Register = register,
        PredicateMode = mode,
    };

    internal static Arm64Operand FromElement(Arm64Register register, Arm64ArrangementSpecifier arrangement, int index) => new()
    {
        Kind = Arm64OperandKind.VectorRegisterElement,
        Register = register,
        Arrangement = arrangement,
        _elementIndex = (byte)index,
    };

    internal static Arm64Operand FromRegisterList(Arm64Register firstRegister, int count, Arm64ArrangementSpecifier arrangement, int stride = 1) => new()
    {
        Kind = Arm64OperandKind.RegisterList,
        Register = firstRegister,
        RegisterCount = count,
        RegisterStride = stride,
        Arrangement = arrangement,
    };

    internal static Arm64Operand FromIndexedRegisterList(Arm64Register firstRegister, int count, Arm64ArrangementSpecifier arrangement, int index) =>
        FromRegisterList(firstRegister, count, arrangement) with { Kind = Arm64OperandKind.IndexedRegisterList, _elementIndex = (byte)index };

    internal static Arm64Operand FromImmediate(long value) => new()
    {
        Kind = Arm64OperandKind.Immediate,
        Immediate = value,
    };

    /// <param name="value">The value before the shift</param>
    /// <param name="shiftType">LSL, or MSL to shift in ones</param>
    /// <param name="amount">The number of bits to shift by</param>
    internal static Arm64Operand FromShiftedImmediate(long value, Arm64ShiftType shiftType, int amount) => new()
    {
        Kind = Arm64OperandKind.Immediate,
        Immediate = shiftType == Arm64ShiftType.MSL ? (value + 1 << amount) - 1 : value << amount,
        ShiftType = shiftType,
        ShiftAmount = amount,
    };

    internal static Arm64Operand FromFloatingPointImmediate(double value) => new()
    {
        Kind = Arm64OperandKind.FloatingPointImmediate,
        FloatingPointImmediate = value,
    };

    internal static Arm64Operand FromNamedImmediate(Arm64NamedImmediateKind kind, long value) => new()
    {
        Kind = Arm64OperandKind.NamedImmediate,
        NamedImmediateKind = kind,
        Immediate = value,
    };

    internal static Arm64Operand FromPcRelative(long offset) => new()
    {
        Kind = Arm64OperandKind.ImmediatePcRelative,
        Immediate = offset,
    };

    internal static Arm64Operand FromMemory() => new() { Kind = Arm64OperandKind.Memory };

    public override readonly string ToString() => Arm64InstructionFormatter.FormatOperand(this);

    /// <summary>
    /// Decoders give an element either its width or the arrangement it's written with, which has the same information.
    /// </summary>
    private readonly Arm64VectorElementWidth GetElementWidthOfArrangement()
    {
        if (Kind is not (Arm64OperandKind.VectorRegisterElement or Arm64OperandKind.IndexedRegisterList))
            return Arm64VectorElementWidth.None;

        return Arrangement switch
        {
            Arm64ArrangementSpecifier.B => Arm64VectorElementWidth.B,
            Arm64ArrangementSpecifier.H or Arm64ArrangementSpecifier.TwoB => Arm64VectorElementWidth.H,
            Arm64ArrangementSpecifier.S or Arm64ArrangementSpecifier.FourB or Arm64ArrangementSpecifier.TwoH => Arm64VectorElementWidth.S,
            Arm64ArrangementSpecifier.D => Arm64VectorElementWidth.D,
            Arm64ArrangementSpecifier.Q => Arm64VectorElementWidth.Q,
            _ => Arm64VectorElementWidth.None,
        };
    }
}
