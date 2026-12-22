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
}
