namespace Disarm.InternalDisassembly;

/// <summary>
/// Helper functions common to the SVE and SME decoders. The ones every decoder can use are in <see cref="DisassembleExtensions"/>.
/// </summary>
internal static class Arm64SveUtils
{
    public static Arm64Register GetZ(this uint instruction, int lowestBit) => Arm64Register.Z0 + (int)instruction.GetBits(lowestBit, 5);

    public static Arm64Register GetPredicate(this uint instruction, int lowestBit, int bitCount) => Arm64Register.P0 + (int)instruction.GetBits(lowestBit, bitCount);

    /// <summary>
    /// The scalar register of an element size: 0 for B up to 4 for a whole vector.
    /// </summary>
    public static Arm64Register ToScalarRegister(uint number, uint size) => size switch
    {
        0 => Arm64Register.B0,
        1 => Arm64Register.H0,
        2 => Arm64Register.S0,
        3 => Arm64Register.D0,
        4 => Arm64Register.V0,
        _ => throw new ArgumentOutOfRangeException(nameof(size), size, null),
    } + (int)number;

    /// <summary>
    /// The scalable arrangement of an element size: 0 for B up to 4 for Q.
    /// </summary>
    public static Arm64ArrangementSpecifier ToArrangement(uint size) => Arm64ArrangementSpecifier.B + (int)size;

    /// <summary>
    /// The element that the index of a dot product selects: not one of those that are multiplied, but as many of them as add up to an element of the result.
    /// </summary>
    public static Arm64Operand ToDotProductGroup(Arm64Operand element, Arm64ArrangementSpecifier resultArrangement) => element with
    {
        VectorElement = new(Arm64VectorElementWidth.B + (resultArrangement - Arm64ArrangementSpecifier.B), element.VectorElement.Index),
    };

    /// <summary>
    /// The highest set bit of the 4-bit tsz field is the element size. The bits below it belong to the shift amount.
    /// </summary>
    public static bool TryGetShiftedElementSize(uint tsz, out uint size)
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
    public static Arm64Operand GetLeftShiftAmount(uint tsz, uint imm3, uint size) => Arm64Operand.FromImmediate((tsz << 3 | imm3) - (8u << (int)size));

    /// <summary>
    /// Right shifts go from 1 to the element size, and are encoded in reverse.
    /// </summary>
    public static Arm64Operand GetRightShiftAmount(uint tsz, uint imm3, uint size) => Arm64Operand.FromImmediate((16u << (int)size) - (tsz << 3 | imm3));
}
