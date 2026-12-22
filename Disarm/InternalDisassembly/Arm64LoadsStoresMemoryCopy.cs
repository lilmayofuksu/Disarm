namespace Disarm.InternalDisassembly;

/// <summary>
/// The instructions that copy or fill a block of memory, in a prologue, a main part and an epilogue.
/// </summary>
internal static partial class Arm64LoadsStores
{
    //Each stage has 16 mnemonics, by op2: its low bits are the unprivileged accesses, its high bits the non-temporal ones
    private static readonly Arm64Mnemonic[] MemoryCopyMnemonics =
    {
        Arm64Mnemonic.CPYFP, Arm64Mnemonic.CPYFPWT, Arm64Mnemonic.CPYFPRT, Arm64Mnemonic.CPYFPT,
        Arm64Mnemonic.CPYFPWN, Arm64Mnemonic.CPYFPWTWN, Arm64Mnemonic.CPYFPRTWN, Arm64Mnemonic.CPYFPTWN,
        Arm64Mnemonic.CPYFPRN, Arm64Mnemonic.CPYFPWTRN, Arm64Mnemonic.CPYFPRTRN, Arm64Mnemonic.CPYFPTRN,
        Arm64Mnemonic.CPYFPN, Arm64Mnemonic.CPYFPWTN, Arm64Mnemonic.CPYFPRTN, Arm64Mnemonic.CPYFPTN,
        Arm64Mnemonic.CPYFM, Arm64Mnemonic.CPYFMWT, Arm64Mnemonic.CPYFMRT, Arm64Mnemonic.CPYFMT,
        Arm64Mnemonic.CPYFMWN, Arm64Mnemonic.CPYFMWTWN, Arm64Mnemonic.CPYFMRTWN, Arm64Mnemonic.CPYFMTWN,
        Arm64Mnemonic.CPYFMRN, Arm64Mnemonic.CPYFMWTRN, Arm64Mnemonic.CPYFMRTRN, Arm64Mnemonic.CPYFMTRN,
        Arm64Mnemonic.CPYFMN, Arm64Mnemonic.CPYFMWTN, Arm64Mnemonic.CPYFMRTN, Arm64Mnemonic.CPYFMTN,
        Arm64Mnemonic.CPYFE, Arm64Mnemonic.CPYFEWT, Arm64Mnemonic.CPYFERT, Arm64Mnemonic.CPYFET,
        Arm64Mnemonic.CPYFEWN, Arm64Mnemonic.CPYFEWTWN, Arm64Mnemonic.CPYFERTWN, Arm64Mnemonic.CPYFETWN,
        Arm64Mnemonic.CPYFERN, Arm64Mnemonic.CPYFEWTRN, Arm64Mnemonic.CPYFERTRN, Arm64Mnemonic.CPYFETRN,
        Arm64Mnemonic.CPYFEN, Arm64Mnemonic.CPYFEWTN, Arm64Mnemonic.CPYFERTN, Arm64Mnemonic.CPYFETN,
        Arm64Mnemonic.CPYP, Arm64Mnemonic.CPYPWT, Arm64Mnemonic.CPYPRT, Arm64Mnemonic.CPYPT,
        Arm64Mnemonic.CPYPWN, Arm64Mnemonic.CPYPWTWN, Arm64Mnemonic.CPYPRTWN, Arm64Mnemonic.CPYPTWN,
        Arm64Mnemonic.CPYPRN, Arm64Mnemonic.CPYPWTRN, Arm64Mnemonic.CPYPRTRN, Arm64Mnemonic.CPYPTRN,
        Arm64Mnemonic.CPYPN, Arm64Mnemonic.CPYPWTN, Arm64Mnemonic.CPYPRTN, Arm64Mnemonic.CPYPTN,
        Arm64Mnemonic.CPYM, Arm64Mnemonic.CPYMWT, Arm64Mnemonic.CPYMRT, Arm64Mnemonic.CPYMT,
        Arm64Mnemonic.CPYMWN, Arm64Mnemonic.CPYMWTWN, Arm64Mnemonic.CPYMRTWN, Arm64Mnemonic.CPYMTWN,
        Arm64Mnemonic.CPYMRN, Arm64Mnemonic.CPYMWTRN, Arm64Mnemonic.CPYMRTRN, Arm64Mnemonic.CPYMTRN,
        Arm64Mnemonic.CPYMN, Arm64Mnemonic.CPYMWTN, Arm64Mnemonic.CPYMRTN, Arm64Mnemonic.CPYMTN,
        Arm64Mnemonic.CPYE, Arm64Mnemonic.CPYEWT, Arm64Mnemonic.CPYERT, Arm64Mnemonic.CPYET,
        Arm64Mnemonic.CPYEWN, Arm64Mnemonic.CPYEWTWN, Arm64Mnemonic.CPYERTWN, Arm64Mnemonic.CPYETWN,
        Arm64Mnemonic.CPYERN, Arm64Mnemonic.CPYEWTRN, Arm64Mnemonic.CPYERTRN, Arm64Mnemonic.CPYETRN,
        Arm64Mnemonic.CPYEN, Arm64Mnemonic.CPYEWTN, Arm64Mnemonic.CPYERTN, Arm64Mnemonic.CPYETN,
    };

    //Each stage has 4 mnemonics, by the low bits of op2. The second half sets the tags as well.
    private static readonly Arm64Mnemonic[] MemorySetMnemonics =
    {
        Arm64Mnemonic.SETP, Arm64Mnemonic.SETPT, Arm64Mnemonic.SETPN, Arm64Mnemonic.SETPTN,
        Arm64Mnemonic.SETM, Arm64Mnemonic.SETMT, Arm64Mnemonic.SETMN, Arm64Mnemonic.SETMTN,
        Arm64Mnemonic.SETE, Arm64Mnemonic.SETET, Arm64Mnemonic.SETEN, Arm64Mnemonic.SETETN,
        Arm64Mnemonic.SETGP, Arm64Mnemonic.SETGPT, Arm64Mnemonic.SETGPN, Arm64Mnemonic.SETGPTN,
        Arm64Mnemonic.SETGM, Arm64Mnemonic.SETGMT, Arm64Mnemonic.SETGMN, Arm64Mnemonic.SETGMTN,
        Arm64Mnemonic.SETGE, Arm64Mnemonic.SETGET, Arm64Mnemonic.SETGEN, Arm64Mnemonic.SETGETN,
    };

    //These only set the tags, so there is no value to fill the memory with
    private static readonly Arm64Mnemonic[] MemoryTagSetMnemonics =
    {
        Arm64Mnemonic.SETGOP, Arm64Mnemonic.SETGOPT, Arm64Mnemonic.SETGOPN, Arm64Mnemonic.SETGOPTN,
        Arm64Mnemonic.SETGOM, Arm64Mnemonic.SETGOMT, Arm64Mnemonic.SETGOMN, Arm64Mnemonic.SETGOMTN,
        Arm64Mnemonic.SETGOE, Arm64Mnemonic.SETGOET, Arm64Mnemonic.SETGOEN, Arm64Mnemonic.SETGOETN,
    };

    private const uint MemoryCopyStageCount = 3;

    private static Arm64Instruction MemoryCopyOrSet(uint instruction)
    {
        var stage = instruction.GetBits(22, 2);
        var options = instruction.GetBits(12, 4);
        var variant = instruction.GetBits(26, 1);
        var destination = instruction.GetX(0);
        var size = instruction.GetX(5);
        var source = instruction.GetX(16);

        //None of the registers can be the same, and addresses can't be in the zero register
        var isUndefined = destination == size || destination == source || size == source || destination == Arm64Register.XZR;
        if (isUndefined)
            return Arm64Instruction.Undefined;

        var isSet = stage == MemoryCopyStageCount;
        if (isSet)
        {
            stage = options >> 2;
            if (stage == MemoryCopyStageCount)
                return Arm64Instruction.Undefined;

            return new()
            {
                Mnemonic = MemorySetMnemonics[((variant * MemoryCopyStageCount + stage) << 2) | (options & 0b11)],
                MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
                Op0 = FromUpdatedAddress(destination),
                Op1 = FromUpdatedRegister(size),
                Op2 = Arm64Operand.FromRegister(source),
            };
        }

        if (source == Arm64Register.XZR)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = MemoryCopyMnemonics[((variant * MemoryCopyStageCount + stage) << 4) | options],
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = FromUpdatedAddress(destination),
            Op1 = FromUpdatedAddress(source),
            Op2 = FromUpdatedRegister(size),
        };
    }

    private static Arm64Instruction MemoryTagSet(uint instruction)
    {
        var options = instruction.GetBits(12, 4);
        var destination = instruction.GetX(0);
        var size = instruction.GetX(5);

        var isUndefined = instruction.GetBits(22, 2) != 0b11 || options >> 2 == MemoryCopyStageCount || destination == size || destination == Arm64Register.XZR;
        if (isUndefined)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = MemoryTagSetMnemonics[options],
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = FromUpdatedAddress(destination),
            Op1 = FromUpdatedRegister(size),
        };
    }

    private static Arm64Operand FromUpdatedAddress(Arm64Register register) => new()
    {
        Kind = Arm64OperandKind.RegisterIndirect,
        Register = register,
        IsWriteBack = true,
    };

    private static Arm64Operand FromUpdatedRegister(Arm64Register register) => new()
    {
        Kind = Arm64OperandKind.Register,
        Register = register,
        IsWriteBack = true,
    };
}
