namespace Disarm.InternalDisassembly;

/// <summary>
/// Loads and stores of allocation tags.
/// </summary>
internal static partial class Arm64LoadsStores
{
    private static Arm64Instruction LoadStoreTag(uint instruction)
    {
        var opc = instruction.GetBits(22, 2);
        var kind = instruction.GetBits(10, 2);
        var offset = (long)instruction.GetSignedBits(12, 9) << Arm64CommonUtils.LOG2_TAG_GRANULE;

        if (kind == 0b00)
        {
            if (opc == 0b01)
                return CreateTagTransfer(Arm64Mnemonic.LDG, instruction.GetX(0), instruction, offset, Arm64MemoryIndexMode.Offset);

            //The ones for many tags at once have no offset
            if (offset != 0)
                return Arm64Instruction.Undefined;

            var multipleTagMnemonic = opc switch
            {
                0b00 => Arm64Mnemonic.STZGM,
                0b10 => Arm64Mnemonic.STGM,
                _ => Arm64Mnemonic.LDGM,
            };
            return CreateTagTransfer(multipleTagMnemonic, instruction.GetX(0), instruction, 0, Arm64MemoryIndexMode.Offset);
        }

        var mnemonic = opc switch
        {
            0b00 => Arm64Mnemonic.STG,
            0b01 => Arm64Mnemonic.STZG,
            0b10 => Arm64Mnemonic.ST2G,
            _ => Arm64Mnemonic.STZ2G,
        };
        var indexMode = kind switch
        {
            0b01 => Arm64MemoryIndexMode.PostIndex,
            0b10 => Arm64MemoryIndexMode.Offset,
            _ => Arm64MemoryIndexMode.PreIndex,
        };

        return CreateTagTransfer(mnemonic, instruction.GetXOrSp(0), instruction, offset, indexMode);
    }

    private static Arm64Instruction CreateTagTransfer(Arm64Mnemonic mnemonic, Arm64Register register, uint instruction, long offset, Arm64MemoryIndexMode indexMode)
    {
        var result = CreateTransfer(mnemonic, Arm64Operand.FromRegister(register), instruction, offset, indexMode);
        result.MnemonicCategory = Arm64MnemonicCategory.MemoryTagging;
        return result;
    }
}
