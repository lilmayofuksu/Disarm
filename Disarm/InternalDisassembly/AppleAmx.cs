namespace Disarm.InternalDisassembly;

/// <summary>
/// Apple's matrix coprocessor (AMX). ARM reserves its encodings and Apple doesn't document them, so this follows
/// <see href="https://github.com/corsix/amx"/>, with the prefix other disassemblers give the names.
/// <br/>
/// An instruction is only an operation and a general register. Everything else, such as the address of a load or the rows of a product,
/// is in the bits of that register when it runs.
/// </summary>
internal static class AppleAmx
{
    private const uint SetOrClear = 17;

    public static bool IsAmx(uint instruction) => (instruction & 0xFFFFFC00) == 0x00201000;

    public static Arm64Instruction Disassemble(uint instruction)
    {
        var operation = instruction.GetBits(5, 5);
        if (operation == SetOrClear)
            return DisassembleSetOrClear(instruction);

        var mnemonic = operation switch
        {
            0 => Arm64Mnemonic.AMXLDX,
            1 => Arm64Mnemonic.AMXLDY,
            2 => Arm64Mnemonic.AMXSTX,
            3 => Arm64Mnemonic.AMXSTY,
            4 => Arm64Mnemonic.AMXLDZ,
            5 => Arm64Mnemonic.AMXSTZ,
            6 => Arm64Mnemonic.AMXLDZI,
            7 => Arm64Mnemonic.AMXSTZI,
            8 => Arm64Mnemonic.AMXEXTRX,
            9 => Arm64Mnemonic.AMXEXTRY,
            10 => Arm64Mnemonic.AMXFMA64,
            11 => Arm64Mnemonic.AMXFMS64,
            12 => Arm64Mnemonic.AMXFMA32,
            13 => Arm64Mnemonic.AMXFMS32,
            14 => Arm64Mnemonic.AMXMAC16,
            15 => Arm64Mnemonic.AMXFMA16,
            16 => Arm64Mnemonic.AMXFMS16,
            18 => Arm64Mnemonic.AMXVECINT,
            19 => Arm64Mnemonic.AMXVECFP,
            20 => Arm64Mnemonic.AMXMATINT,
            21 => Arm64Mnemonic.AMXMATFP,
            22 => Arm64Mnemonic.AMXGENLUT,
            _ => Arm64Mnemonic.INVALID,
        };

        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.AppleMatrixCoprocessor,
            Op0 = Arm64Operand.FromRegister(instruction.GetX(0)),
        };
    }

    //The only operation with an immediate in place of the register: 0 turns AMX on for the thread, 1 turns it off
    private static Arm64Instruction DisassembleSetOrClear(uint instruction) => instruction.GetBits(0, 5) switch
    {
        0 => new() { Mnemonic = Arm64Mnemonic.AMXSET, MnemonicCategory = Arm64MnemonicCategory.AppleMatrixCoprocessor },
        1 => new() { Mnemonic = Arm64Mnemonic.AMXCLR, MnemonicCategory = Arm64MnemonicCategory.AppleMatrixCoprocessor },
        _ => Arm64Instruction.Undefined,
    };
}
