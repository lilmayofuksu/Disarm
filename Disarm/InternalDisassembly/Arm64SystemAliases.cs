namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of branches and system instructions.
/// </summary>
internal static class Arm64SystemAliases
{
    private enum RegisterUse
    {
        None,
        Optional,
        Required,
    }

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

        switch (crn)
        {
            case 0b0111:
                RemapCacheOrTranslationOperation(ref instruction, operation, register, hasRegister);
                break;
            case 0b1000 or 0b1001 when Arm64SystemOperandNames.IsTlbInvalidation(operation):
                RemapNamedOperation(ref instruction, Arm64Mnemonic.TLBI, Arm64NamedImmediateKind.TlbInvalidation, operation, register, GetRegisterUseOfTlbInvalidation(operation));
                break;
            case 0b1010 when Arm64SystemOperandNames.IsPermissionLookasideBufferInvalidation(operation):
                RemapNamedOperation(ref instruction, Arm64Mnemonic.PLBI, Arm64NamedImmediateKind.PermissionLookasideBufferInvalidation, operation, register, GetRegisterUseOfPermissionInvalidation(operation));
                break;
            case 0b1100:
                RemapInterruptControllerOperation(ref instruction, operation, register);
                break;
        }
    }

    private static void RemapCacheOrTranslationOperation(ref Arm64Instruction instruction, uint operation, Arm64Operand register, bool hasRegister)
    {
        switch (operation)
        {
            case 0b000_0111_0001_000 or 0b000_0111_0101_000 when !hasRegister: //IALLUIS and IALLU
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
            case 0b110_0111_0000_000:
                instruction = Create(Arm64Mnemonic.APAS, register);
                return;
        }

        if (Arm64SystemOperandNames.ResolveDataCacheOperation(operation) != null)
            instruction = CreateNamed(Arm64Mnemonic.DC, Arm64NamedImmediateKind.DataCacheOperation, operation, register);
        else if (Arm64SystemOperandNames.ResolveAddressTranslation(operation) != null)
            instruction = CreateNamed(Arm64Mnemonic.AT, Arm64NamedImmediateKind.AddressTranslation, operation, register);
    }

    /// <summary>
    /// Turns a system operation into its own instruction, unless it has a register that instruction doesn't have.
    /// </summary>
    private static void RemapNamedOperation(ref Arm64Instruction instruction, Arm64Mnemonic mnemonic, Arm64NamedImmediateKind kind, uint operation, Arm64Operand register, RegisterUse registerUse)
    {
        var hasRegister = register.Register != Arm64Register.XZR;
        if (registerUse == RegisterUse.None && hasRegister)
            return;

        instruction = CreateNamed(mnemonic, kind, operation, hasRegister || registerUse == RegisterUse.Required ? register : default);
    }

    //GIC and GSB (FEAT_GCIE)
    private static void RemapInterruptControllerOperation(ref Arm64Instruction instruction, uint operation, Arm64Operand register)
    {
        const uint endOfInterrupt = 0b000_1100_0001_111;

        //The operations with a CRm of 3 have a result, so they're only a GICR and never a GIC
        switch (operation.GetBits(3, 4))
        {
            case 0b0000 when Arm64SystemOperandNames.ResolveInterruptControllerBarrierOption(operation) != null:
                RemapNamedOperation(ref instruction, Arm64Mnemonic.GSB, Arm64NamedImmediateKind.InterruptControllerBarrierOption, operation, register, RegisterUse.None);
                if (instruction.Mnemonic == Arm64Mnemonic.GSB)
                    instruction.MnemonicCategory = Arm64MnemonicCategory.Barrier;
                break;
            case 0b0001 or 0b0010 when Arm64SystemOperandNames.ResolveInterruptControllerOperation(operation) != null:
                var registerUse = operation == endOfInterrupt ? RegisterUse.None : RegisterUse.Required;
                RemapNamedOperation(ref instruction, Arm64Mnemonic.GIC, Arm64NamedImmediateKind.InterruptControllerOperation, operation, register, registerUse);
                break;
        }
    }

    private static void RemapSystemOperationWithResult(ref Arm64Instruction instruction, uint encoding)
    {
        var register = Arm64Operand.FromRegister(encoding.GetX(0));
        var operation = encoding.GetBits(5, 14); //op1:CRn:CRm:op2

        switch (operation)
        {
            case 0b011_0111_0111_001:
                instruction = Create(Arm64Mnemonic.GCSPOPM, register.Register == Arm64Register.XZR ? default : register);
                break;
            case 0b011_0111_0111_011:
                instruction = Create(Arm64Mnemonic.GCSSS2, register);
                break;
            case 0b000_1100_0011_000 or 0b000_1100_0011_001: //CDIA and CDNMIA
                instruction = Create(Arm64Mnemonic.GICR, register);
                instruction.Op1 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.InterruptControllerOperation, operation);
                break;
        }
    }

    private static void RemapSystemOperationOnPair(ref Arm64Instruction instruction, uint encoding)
    {
        var operation = encoding.GetBits(5, 14); //op1:CRn:CRm:op2
        if (!InvalidatesTranslationsOfAddress(operation))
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
    /// Whether an operation is for a virtual or intermediate physical address, or a range of them. Those can have a pair of registers.
    /// </summary>
    private static bool InvalidatesTranslationsOfAddress(uint operation)
    {
        const uint operationMask = 0b111_1110_0000_111; //op1, CRn without the nXS bit, and op2
        const uint invalidationOfAddressSpace = 0b000_1000_0000_010; //ASIDE1

        return Arm64SystemOperandNames.IsTlbInvalidation(operation)
            && Arm64SystemOperandNames.ResolveGranuleInvalidation(operation) == null
            && GetRegisterUseOfTlbInvalidation(operation) == RegisterUse.Required
            && (operation & operationMask) != invalidationOfAddressSpace;
    }

    /// <summary>
    /// Operations that invalidate everything (VMALLE1, ALLE2, VMALLS12E1, PAALL...) don't need a register, but those for other PEs
    /// can have one with the domain they are limited to (FEAT_TLBID).
    /// </summary>
    private static RegisterUse GetRegisterUseOfTlbInvalidation(uint operation)
    {
        const uint granuleInvalidationForOtherPes = 0b110_1000_0001_100; //PAALLOS

        var crm = operation.GetBits(3, 4);
        var op2 = operation.GetBits(0, 3);
        var isForRangeOrDirtyState = crm is 0b0010 or 0b0101 or 0b0110;
        var isForAddressOfStage2 = crm is 0b0000 or 0b0100;

        var invalidatesEverything = isForRangeOrDirtyState
            ? op2 == 0b010 //VMALLWS2E1
            : !isForAddressOfStage2 && op2 is 0b000 or 0b100 or 0b110;
        if (!invalidatesEverything)
            return RegisterUse.Required;

        var isForThisPe = crm is 0b0110 or 0b0111;
        return isForThisPe || operation == granuleInvalidationForOtherPes ? RegisterUse.None : RegisterUse.Optional;
    }

    private static RegisterUse GetRegisterUseOfPermissionInvalidation(uint operation)
    {
        var op1 = operation.GetBits(11, 3);
        var op2 = operation.GetBits(0, 3);
        if (op2 is not (0b000 or 0b100)) //VMALLE1, ALLE1, ALLE2 and ALLE3
            return RegisterUse.Required;

        var isForThisPe = operation.GetBits(3, 3) == 0b111;
        var isForEl3 = op1 == 0b110;
        return isForThisPe || isForEl3 ? RegisterUse.None : RegisterUse.Optional;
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
