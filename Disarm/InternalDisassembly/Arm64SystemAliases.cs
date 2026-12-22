namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of branches and system instructions.
/// </summary>
internal static class Arm64SystemAliases
{
    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.SYS:
                RemapSystemOperation(ref instruction, encoding);
                break;
            case Arm64Mnemonic.SYSL:
                RemapSystemOperationWithResult(ref instruction, encoding);
                break;
            case Arm64Mnemonic.SYSP:
                RemapSystemOperationOnPair(ref instruction, encoding);
                break;
            case Arm64Mnemonic.DSB:
                RemapSynchronizationBarrier(ref instruction);
                break;
            case Arm64Mnemonic.MSR:
                RemapStreamingModeControl(ref instruction, encoding);
                break;
        }
    }

    private static void RemapSystemOperation(ref Arm64Instruction instruction, uint encoding)
    {
        var crn = encoding.GetBits(12, 4);
        var operation = encoding.GetBits(5, 14); //op1:CRn:CRm:op2
        var hasRegister = encoding.GetBits(0, 5) != 0b11111;
        var register = Arm64Operand.FromRegister(encoding.GetX(0));

        if (crn is 0b1000 or 0b1001)
        {
            if (Arm64SystemOperandNames.IsTlbInvalidation(operation))
                instruction = CreateNamed(Arm64Mnemonic.TLBI, Arm64NamedImmediateKind.TlbInvalidation, operation, InvalidatesWholeTlb(operation) ? default : register);
            return;
        }

        if (crn != 0b0111)
            return;

        switch (operation)
        {
            case 0b000_0111_0001_000 or 0b000_0111_0101_000: //IALLUIS and IALLU
                instruction = CreateNamed(Arm64Mnemonic.IC, Arm64NamedImmediateKind.InstructionCacheOperation, operation);
                return;
            case 0b011_0111_0101_001: //IVAU
                instruction = CreateNamed(Arm64Mnemonic.IC, Arm64NamedImmediateKind.InstructionCacheOperation, operation, register);
                return;
            case 0b000_0111_0111_100 when !hasRegister:
                instruction = Create(Arm64Mnemonic.GCSPUSHX);
                return;
            case 0b000_0111_0111_101 when !hasRegister:
                instruction = Create(Arm64Mnemonic.GCSPOPCX);
                return;
            case 0b000_0111_0111_110 when !hasRegister:
                instruction = Create(Arm64Mnemonic.GCSPOPX);
                return;
            case 0b001_0111_0010_100 or 0b001_0111_0010_101 when !hasRegister:
                instruction = CreateNamed(Arm64Mnemonic.BRB, Arm64NamedImmediateKind.BranchRecordOperation, operation);
                return;
            case 0b011_0111_0010_111:
                instruction = Create(Arm64Mnemonic.TRCIT, register);
                return;
            case 0b011_0111_0011_100:
                instruction = CreateNamed(Arm64Mnemonic.CFP, Arm64NamedImmediateKind.PredictionRestriction, operation, register);
                return;
            case 0b011_0111_0011_101:
                instruction = CreateNamed(Arm64Mnemonic.DVP, Arm64NamedImmediateKind.PredictionRestriction, operation, register);
                return;
            case 0b011_0111_0011_110:
                instruction = CreateNamed(Arm64Mnemonic.COSP, Arm64NamedImmediateKind.PredictionRestriction, operation, register);
                return;
            case 0b011_0111_0011_111:
                instruction = CreateNamed(Arm64Mnemonic.CPP, Arm64NamedImmediateKind.PredictionRestriction, operation, register);
                return;
            case 0b011_0111_0111_000:
                instruction = Create(Arm64Mnemonic.GCSPUSHM, register);
                return;
            case 0b011_0111_0111_010:
                instruction = Create(Arm64Mnemonic.GCSSS1, register);
                return;
        }

        if (Arm64SystemOperandNames.ResolveDataCacheOperation(operation) != null)
            instruction = CreateNamed(Arm64Mnemonic.DC, Arm64NamedImmediateKind.DataCacheOperation, operation, register);
        else if (Arm64SystemOperandNames.ResolveAddressTranslation(operation) != null)
            instruction = CreateNamed(Arm64Mnemonic.AT, Arm64NamedImmediateKind.AddressTranslation, operation, register);
    }

    private static void RemapSystemOperationWithResult(ref Arm64Instruction instruction, uint encoding)
    {
        var register = Arm64Operand.FromRegister(encoding.GetX(0));

        switch (encoding.GetBits(5, 14)) //op1:CRn:CRm:op2
        {
            case 0b011_0111_0111_001:
                instruction = Create(Arm64Mnemonic.GCSPOPM, register.Register == Arm64Register.XZR ? default : register);
                break;
            case 0b011_0111_0111_011:
                instruction = Create(Arm64Mnemonic.GCSSS2, register);
                break;
        }
    }

    private static void RemapSystemOperationOnPair(ref Arm64Instruction instruction, uint encoding)
    {
        var operation = encoding.GetBits(5, 14); //op1:CRn:CRm:op2
        if (!Arm64SystemOperandNames.IsTlbInvalidation(operation))
            return;

        instruction = CreateNamed(Arm64Mnemonic.TLBIP, Arm64NamedImmediateKind.TlbInvalidation, operation, Arm64Operand.FromRegister(encoding.GetX(0)));
        instruction.Op2 = Arm64Operand.FromRegister(Arm64System.GetSecondOfPair(encoding.GetBits(0, 5)));
    }

    private static void RemapSynchronizationBarrier(ref Arm64Instruction instruction)
    {
        if (instruction.Op0.NamedImmediateKind != Arm64NamedImmediateKind.BarrierOption)
            return;

        var mnemonic = instruction.Op0Imm switch
        {
            0b0000 => Arm64Mnemonic.SSBB,
            0b0100 => Arm64Mnemonic.PSSBB,
            0b1100 => Arm64Mnemonic.DFB,
            _ => Arm64Mnemonic.DSB,
        };

        if (mnemonic != Arm64Mnemonic.DSB)
            instruction = new() { Mnemonic = mnemonic, MnemonicCategory = Arm64MnemonicCategory.Barrier };
    }

    private static void RemapStreamingModeControl(ref Arm64Instruction instruction, uint encoding)
    {
        const uint streamingModeControlMask = 0b111_1111_0000_111 << 5; //op1, CRn and op2
        const uint streamingModeControl = 0b011_0100_0000_011 << 5;

        if (instruction.Op0.NamedImmediateKind != Arm64NamedImmediateKind.ProcessStateField || (encoding & streamingModeControlMask) != streamingModeControl)
            return;

        const uint bothStreamingModeAndZa = 0b11;
        var controlled = encoding.GetBits(9, 2);

        instruction.Mnemonic = encoding.TestBit(8) ? Arm64Mnemonic.SMSTART : Arm64Mnemonic.SMSTOP;
        instruction.Op0 = controlled == bothStreamingModeAndZa ? default : Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.StreamingModeControl, controlled);
        instruction.Op1 = default;
    }

    /// <summary>
    /// Operations that invalidate everything (VMALLE1, ALLE2, VMALLS12E1, PAALL...) take no register. Together with ASIDE1,
    /// they have the even numbers among those that aren't for a range or for a stage 2 address.
    /// </summary>
    private static bool InvalidatesWholeTlb(uint operation)
    {
        var crm = (operation >> 3) & 0b1111;
        var op2 = operation & 0b111;
        return crm is 0b0001 or 0b0011 or 0b0111 && op2 is 0b000 or 0b100 or 0b110;
    }

    private static Arm64Instruction CreateNamed(Arm64Mnemonic mnemonic, Arm64NamedImmediateKind kind, uint operation, Arm64Operand register = default) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.System,
        Op0 = Arm64Operand.FromNamedImmediate(kind, operation),
        Op1 = register,
    };

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic, Arm64Operand register = default) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.System,
        Op0 = register,
    };
}
