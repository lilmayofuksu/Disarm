using System.Runtime.CompilerServices;

namespace Disarm.InternalDisassembly;

internal static class DisassembleExtensions
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TestBit(this uint instruction, int bit) => (instruction & (1u << bit)) != 0;
    
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TestPattern(this uint original, int maskAndPattern) => (original & maskAndPattern) == maskAndPattern;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TestPattern(this uint original, int mask, int pattern) => (original & mask) == pattern;

    /// <summary>
    /// Reads a field of <paramref name="count"/> bits.
    /// </summary>
    public static uint GetBits(this uint instruction, int lowestBit, int count) => (instruction >> lowestBit) & ((1u << count) - 1);

    public static int GetSignedBits(this uint instruction, int lowestBit, int count) => (int)(instruction << (32 - lowestBit - count)) >> (32 - count);

    /// <summary>
    /// Reads a register where number 31 is the stack pointer.
    /// </summary>
    public static Arm64Register GetXOrSp(this uint instruction, int lowestBit) => ToRegisterOrSp(instruction.GetBits(lowestBit, 5), true);

    public static Arm64Register GetX(this uint instruction, int lowestBit) => Arm64Register.X0 + (int)instruction.GetBits(lowestBit, 5);

    public static Arm64Register GetW(this uint instruction, int lowestBit) => Arm64Register.W0 + (int)instruction.GetBits(lowestBit, 5);

    public static Arm64Register ToRegisterOrSp(uint number, bool is64Bit)
    {
        if (number == 31)
            return is64Bit ? Arm64Register.SP : Arm64Register.WSP;

        return (is64Bit ? Arm64Register.X0 : Arm64Register.W0) + (int)number;
    }
}
