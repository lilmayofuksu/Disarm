namespace Disarm.InternalDisassembly;

/// <summary>
/// Finds out which registers an instruction reads and writes, from its operands and the few things that don't show in them.
/// </summary>
internal static class Arm64RegisterAccess
{
    private const Arm64OperandAccess ReadAndWrite = Arm64OperandAccess.Read | Arm64OperandAccess.Write;

    //A 64-byte load or store only names the first of its registers
    private const int BlockRegisterCount = 8;

    private const long AllTiles = 0xFF;

    public static Arm64RegisterSet GetRegisters(in Arm64Instruction instruction, Arm64OperandAccess access)
    {
        var pattern = Arm64AccessPatterns.Get(instruction.Mnemonic);
        var registers = access == Arm64OperandAccess.Read ? GetImplicitlyRead(instruction) : GetImplicitlyWritten(instruction);

        if ((Arm64FlagsAccess.Get(instruction) & access) != 0)
            registers = registers.With(Arm64Register.NZCV);

        for (var i = 0; i < Arm64Instruction.MaxOperandCount; i++)
        {
            var operand = instruction.GetOperand(i);
            if (operand.Kind == Arm64OperandKind.None)
                break;

            if (operand.Kind == Arm64OperandKind.Memory)
                registers = AddMemory(registers, instruction, access);
            else if (operand.Kind == Arm64OperandKind.RegisterIndirect)
                registers = access == Arm64OperandAccess.Read || operand.IsWriteBack ? registers.With(operand.Register) : registers;
            else if ((GetOperandAccess(instruction, operand, i, pattern) & access) != 0)
                registers = AddRegisters(registers, instruction.Mnemonic, operand, i);

            //A slice is selected by a register, whatever happens to the slice
            if (operand.Kind == Arm64OperandKind.Slice && access == Arm64OperandAccess.Read)
                registers = registers.With(operand.IndexRegister);
        }

        return registers;
    }

    public static Arm64OperandAccess GetOperandAccess(in Arm64Instruction instruction, int index) =>
        GetOperandAccess(instruction, instruction.GetOperand(index), index, Arm64AccessPatterns.Get(instruction.Mnemonic));

    private static Arm64OperandAccess GetOperandAccess(in Arm64Instruction instruction, in Arm64Operand operand, int index, Arm64AccessPattern pattern)
    {
        switch (operand.Kind)
        {
            case Arm64OperandKind.Register:
            case Arm64OperandKind.VectorRegisterElement:
            case Arm64OperandKind.RegisterList:
            case Arm64OperandKind.IndexedRegisterList:
            case Arm64OperandKind.Tile:
            case Arm64OperandKind.Slice:
                return GetRegisterAccess(instruction, operand, index, pattern);
            case Arm64OperandKind.Memory:
                return GetMemoryAccess(pattern);
            case Arm64OperandKind.RegisterIndirect:
                //The destination of a memory copy or set comes first, before the source
                return index == 0 ? Arm64OperandAccess.Write : GetMemoryAccess(pattern);
            case Arm64OperandKind.ImmediatePcRelative:
                //Other loads and branches don't load from there
                return instruction.Mnemonic is Arm64Mnemonic.LDR or Arm64Mnemonic.LDRSW ? Arm64OperandAccess.Read : Arm64OperandAccess.None;
            case Arm64OperandKind.NamedImmediate:
                return GetNamedAccess(operand);
            default:
                return Arm64OperandAccess.None;
        }
    }

    private static Arm64OperandAccess GetRegisterAccess(in Arm64Instruction instruction, in Arm64Operand operand, int index, Arm64AccessPattern pattern)
    {
        if (operand.IsWriteBack)
            return ReadAndWrite;

        if (instruction.Mnemonic == Arm64Mnemonic.SYS && InvalidatesEverything(instruction))
            return Arm64OperandAccess.None;

        return index switch
        {
            0 => pattern switch
            {
                Arm64AccessPattern.UpdatesFirst or Arm64AccessPattern.CompareAndSwap or Arm64AccessPattern.AtomicPair => ReadAndWrite,
                Arm64AccessPattern.ReadsAll or Arm64AccessPattern.Prefetch or Arm64AccessPattern.Store or Arm64AccessPattern.AtomicLoad or Arm64AccessPattern.AtomicStore => Arm64OperandAccess.Read,
                _ => KeepsPartOfFirst(instruction) ? ReadAndWrite : Arm64OperandAccess.Write,
            },
            1 => pattern switch
            {
                Arm64AccessPattern.WritesFirstTwo or Arm64AccessPattern.AtomicLoad => Arm64OperandAccess.Write,
                Arm64AccessPattern.ClearsSecond or Arm64AccessPattern.AtomicPair => ReadAndWrite,
                _ => Arm64OperandAccess.Read,
            },
            _ => Arm64OperandAccess.Read,
        };
    }

    /// <summary>
    /// Whether a system instruction invalidates a whole instruction cache or TLB. Those ignore their register, and their aliases don't have one.
    /// </summary>
    private static bool InvalidatesEverything(in Arm64Instruction instruction)
    {
        var op1 = instruction.Op0Imm;
        var crn = instruction.Op1Imm;
        var crm = instruction.Op2Imm;
        var op2 = instruction.Op3Imm;

        return crn switch
        {
            //IALLUIS and IALLU
            0b0111 => op1 == 0b000 && crm is 0b0001 or 0b0101 && op2 == 0b000,
            //VMALLE1, ALLE2, ALLE1, VMALLS12E1, ALLE3 and PAALL, with their IS, OS and nXS variants
            0b1000 or 0b1001 => crm is 0b0001 or 0b0011 or 0b0111 && op1 switch
            {
                0b000 => op2 == 0b000,
                0b100 => op2 is 0b000 or 0b100 or 0b110,
                0b110 => op2 is 0b000 or 0b100,
                _ => false,
            },
            _ => false,
        };
    }

    /// <summary>
    /// Whether the operands show that the first one is only partly written.
    /// </summary>
    private static bool KeepsPartOfFirst(in Arm64Instruction instruction)
    {
        switch (instruction.Op0Kind)
        {
            //A predicate moved to the first part of a vector sets the other parts to zero
            case Arm64OperandKind.VectorRegisterElement:
                return instruction.Mnemonic != Arm64Mnemonic.PMOV || instruction.Op0VectorElement.Index != 0;
            case Arm64OperandKind.IndexedRegisterList:
            case Arm64OperandKind.Tile:
            case Arm64OperandKind.Slice:
                return true;
        }

        //Inactive elements keep their value
        if (instruction.Op1.PredicateMode == Arm64PredicateMode.Merging)
            return true;

        //Only the vector forms have no other source than the immediate
        return instruction.Mnemonic is Arm64Mnemonic.ORR or Arm64Mnemonic.BIC && instruction.Op1Kind == Arm64OperandKind.Immediate;
    }

    private static Arm64OperandAccess GetMemoryAccess(Arm64AccessPattern pattern) => pattern switch
    {
        Arm64AccessPattern.ComputesAddress or Arm64AccessPattern.Prefetch => Arm64OperandAccess.None,
        Arm64AccessPattern.Store or Arm64AccessPattern.StoreWithStatus => Arm64OperandAccess.Write,
        Arm64AccessPattern.AtomicLoad or Arm64AccessPattern.AtomicStore or Arm64AccessPattern.CompareAndSwap or Arm64AccessPattern.AtomicPair => ReadAndWrite,
        _ => Arm64OperandAccess.Read,
    };

    private static Arm64OperandAccess GetNamedAccess(in Arm64Operand operand) => operand.NamedImmediateKind switch
    {
        Arm64NamedImmediateKind.ReadableSystemRegister => Arm64OperandAccess.Read,
        Arm64NamedImmediateKind.WritableSystemRegister or Arm64NamedImmediateKind.ProcessStateField or Arm64NamedImmediateKind.StreamingModeControl => Arm64OperandAccess.Write,
        //ZERO keeps the tiles that aren't in the mask
        Arm64NamedImmediateKind.TileMask => operand.Immediate switch
        {
            0 => Arm64OperandAccess.None,
            AllTiles => Arm64OperandAccess.Write,
            _ => ReadAndWrite,
        },
        _ => Arm64OperandAccess.None,
    };

    private static Arm64RegisterSet AddMemory(Arm64RegisterSet registers, in Arm64Instruction instruction, Arm64OperandAccess access)
    {
        if (access == Arm64OperandAccess.Read)
            return registers.With(instruction.MemBase).With(instruction.MemAddendReg);

        return instruction.MemIndexMode == Arm64MemoryIndexMode.Offset ? registers : registers.With(instruction.MemBase);
    }

    private static Arm64RegisterSet AddRegisters(Arm64RegisterSet registers, Arm64Mnemonic mnemonic, in Arm64Operand operand, int index)
    {
        switch (operand.Kind)
        {
            case Arm64OperandKind.Register:
                return registers.WithList(operand.Register, IsFirstOfBlock(mnemonic, index) ? BlockRegisterCount : 1, 1);
            case Arm64OperandKind.VectorRegisterElement:
            case Arm64OperandKind.Tile:
            case Arm64OperandKind.Slice:
                return registers.With(operand.Register);
            case Arm64OperandKind.RegisterList:
            case Arm64OperandKind.IndexedRegisterList:
                return registers.WithList(operand.Register, operand.RegisterCount, operand.RegisterStride);
            case Arm64OperandKind.NamedImmediate when operand.NamedImmediateKind == Arm64NamedImmediateKind.TileMask:
                return registers.With(Arm64Register.ZA);
            default:
                return registers;
        }
    }

    private static bool IsFirstOfBlock(Arm64Mnemonic mnemonic, int index) => mnemonic switch
    {
        Arm64Mnemonic.LD64B or Arm64Mnemonic.ST64B => index == 0,
        //The status comes before it
        Arm64Mnemonic.ST64BV or Arm64Mnemonic.ST64BV0 => index == 1,
        _ => false,
    };

    private static Arm64RegisterSet GetImplicitlyRead(in Arm64Instruction instruction)
    {
        var none = Arm64RegisterSet.Empty;

        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.RET when instruction.Op0Kind == Arm64OperandKind.None:
            case Arm64Mnemonic.PACIAZ or Arm64Mnemonic.PACIBZ or Arm64Mnemonic.AUTIAZ or Arm64Mnemonic.AUTIBZ or Arm64Mnemonic.XPACLRI:
                return none.With(Arm64Register.X30);

            //The return address, with the stack pointer as the modifier
            case Arm64Mnemonic.RETAA or Arm64Mnemonic.RETAB:
            case Arm64Mnemonic.PACIASP or Arm64Mnemonic.PACIBSP or Arm64Mnemonic.AUTIASP or Arm64Mnemonic.AUTIBSP:
                return none.With(Arm64Register.X30).With(Arm64Register.SP);

            case Arm64Mnemonic.ERETAA or Arm64Mnemonic.ERETAB:
                return none.With(Arm64Register.SP);

            case Arm64Mnemonic.PACIA1716 or Arm64Mnemonic.PACIB1716 or Arm64Mnemonic.AUTIA1716 or Arm64Mnemonic.AUTIB1716:
                return none.With(Arm64Register.X16).With(Arm64Register.X17);

            case Arm64Mnemonic.RDFFR or Arm64Mnemonic.RDFFRS:
            //A fault clears elements from there on, the ones before keep their value
            case >= Arm64Mnemonic.LDFF1B and <= Arm64Mnemonic.LDFF1W:
            case >= Arm64Mnemonic.LDNF1B and <= Arm64Mnemonic.LDNF1W:
                return none.With(Arm64Register.FFR);

            default:
                return none;
        }
    }

    private static Arm64RegisterSet GetImplicitlyWritten(in Arm64Instruction instruction)
    {
        var none = Arm64RegisterSet.Empty;

        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.BL:
            case Arm64Mnemonic.BLR or Arm64Mnemonic.BLRAA or Arm64Mnemonic.BLRAAZ or Arm64Mnemonic.BLRAB or Arm64Mnemonic.BLRABZ:
            case Arm64Mnemonic.PACIAZ or Arm64Mnemonic.PACIBZ or Arm64Mnemonic.AUTIAZ or Arm64Mnemonic.AUTIBZ or Arm64Mnemonic.XPACLRI:
            case Arm64Mnemonic.PACIASP or Arm64Mnemonic.PACIBSP or Arm64Mnemonic.AUTIASP or Arm64Mnemonic.AUTIBSP:
                return none.With(Arm64Register.X30);

            case Arm64Mnemonic.PACIA1716 or Arm64Mnemonic.PACIB1716 or Arm64Mnemonic.AUTIA1716 or Arm64Mnemonic.AUTIB1716:
                return none.With(Arm64Register.X17);

            case Arm64Mnemonic.SETFFR or Arm64Mnemonic.WRFFR:
            case >= Arm64Mnemonic.LDFF1B and <= Arm64Mnemonic.LDFF1W:
            case >= Arm64Mnemonic.LDNF1B and <= Arm64Mnemonic.LDNF1W:
                return none.With(Arm64Register.FFR);

            default:
                return none;
        }
    }
}
