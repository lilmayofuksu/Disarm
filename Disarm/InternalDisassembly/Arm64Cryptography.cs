namespace Disarm.InternalDisassembly;

/// <summary>
/// The SHA512, SHA3, SM3 and SM4 instructions.
/// </summary>
internal static class Arm64Cryptography
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (instruction >> 24 != 0xCE)
            return Arm64Instruction.Undefined;

        var hasFourRegisters = !instruction.TestBit(15);
        return instruction.GetBits(21, 3) switch
        {
            0b000 when hasFourRegisters => FourRegisters(instruction, Arm64Mnemonic.EOR3, Arm64ArrangementSpecifier.SixteenB),
            0b001 when hasFourRegisters => FourRegisters(instruction, Arm64Mnemonic.BCAX, Arm64ArrangementSpecifier.SixteenB),
            0b010 when hasFourRegisters => FourRegisters(instruction, Arm64Mnemonic.SM3SS1, Arm64ArrangementSpecifier.FourS),
            0b010 => TwoRegistersAndElement(instruction),
            0b011 when !hasFourRegisters => ThreeRegisters(instruction),
            0b100 => ExclusiveOrAndRotate(instruction),
            0b110 => TwoRegisters(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
    }

    private static Arm64Instruction FourRegisters(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier arrangement) =>
        Create(instruction, mnemonic, arrangement) with
        {
            Op2 = Arm64VectorArithmetic.GetVector(instruction, 16, arrangement),
            Op3 = Arm64VectorArithmetic.GetVector(instruction, 10, arrangement),
        };

    private static Arm64Instruction TwoRegistersAndElement(uint instruction)
    {
        if (instruction.TestBit(14))
            return Arm64Instruction.Undefined;

        var mnemonic = instruction.GetBits(10, 2) switch
        {
            0b00 => Arm64Mnemonic.SM3TT1A,
            0b01 => Arm64Mnemonic.SM3TT1B,
            0b10 => Arm64Mnemonic.SM3TT2A,
            _ => Arm64Mnemonic.SM3TT2B,
        };

        return Create(instruction, mnemonic, Arm64ArrangementSpecifier.FourS) with
        {
            Op2 = Arm64VectorByElement.CreateElement(instruction.GetBits(16, 5), Arm64VectorElementWidth.S, instruction.GetBits(12, 2)),
        };
    }

    private static Arm64Instruction ThreeRegisters(uint instruction)
    {
        if (instruction.GetBits(12, 2) != 0)
            return Arm64Instruction.Undefined;

        //SHA512H and SHA512H2 work on whole registers, apart from their last operand
        var opcode = instruction.GetBits(14, 1) << 2 | instruction.GetBits(10, 2);
        var (mnemonic, arrangement, lastArrangement) = opcode switch
        {
            0b000 => (Arm64Mnemonic.SHA512H, Arm64ArrangementSpecifier.None, Arm64ArrangementSpecifier.TwoD),
            0b001 => (Arm64Mnemonic.SHA512H2, Arm64ArrangementSpecifier.None, Arm64ArrangementSpecifier.TwoD),
            0b010 => (Arm64Mnemonic.SHA512SU1, Arm64ArrangementSpecifier.TwoD, Arm64ArrangementSpecifier.TwoD),
            0b011 => (Arm64Mnemonic.RAX1, Arm64ArrangementSpecifier.TwoD, Arm64ArrangementSpecifier.TwoD),
            0b100 => (Arm64Mnemonic.SM3PARTW1, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.FourS),
            0b101 => (Arm64Mnemonic.SM3PARTW2, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.FourS),
            0b110 => (Arm64Mnemonic.SM4EKEY, Arm64ArrangementSpecifier.FourS, Arm64ArrangementSpecifier.FourS),
            _ => (Arm64Mnemonic.INVALID, Arm64ArrangementSpecifier.None, Arm64ArrangementSpecifier.None),
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return Create(instruction, mnemonic, arrangement) with { Op2 = Arm64VectorArithmetic.GetVector(instruction, 16, lastArrangement) };
    }

    private static Arm64Instruction ExclusiveOrAndRotate(uint instruction) =>
        Create(instruction, Arm64Mnemonic.XAR, Arm64ArrangementSpecifier.TwoD) with
        {
            Op2 = Arm64VectorArithmetic.GetVector(instruction, 16, Arm64ArrangementSpecifier.TwoD),
            Op3 = Arm64Operand.FromImmediate(instruction.GetBits(10, 6)),
        };

    private static Arm64Instruction TwoRegisters(uint instruction) => instruction.GetBits(10, 11) switch
    {
        0b00000_1000_00 => Create(instruction, Arm64Mnemonic.SHA512SU0, Arm64ArrangementSpecifier.TwoD),
        0b00000_1000_01 => Create(instruction, Arm64Mnemonic.SM4E, Arm64ArrangementSpecifier.FourS),
        _ => Arm64Instruction.Undefined,
    };

    private static Arm64Instruction Create(uint instruction, Arm64Mnemonic mnemonic, Arm64ArrangementSpecifier arrangement) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.SimdCryptographic,
        Op0 = Arm64VectorArithmetic.GetVector(instruction, 0, arrangement),
        Op1 = Arm64VectorArithmetic.GetVector(instruction, 5, arrangement),
    };
}
