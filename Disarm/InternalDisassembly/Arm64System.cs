namespace Disarm.InternalDisassembly;

/// <summary>
/// Everything that starts with 0xD5: hints, barriers, PSTATE, system registers and system operations.
/// </summary>
internal static class Arm64System
{
    public static Arm64Instruction Disassemble(uint instruction)
    {
        //Bit 23 is only set for changes of TINDEX, bit 22 for instructions on a pair of registers and bit 21 for those that read (L). Bits 19 and 20
        //are op0: 0 is for instructions with fields of their own, 1 for system operations, and 2 and 3 for system registers.
        switch (instruction.GetBits(19, 5))
        {
            case 0b0_0_0_00:
                return HintBarrierOrPstate(instruction);
            case 0b0_0_1_00 when IsHint(instruction):
                return Arm64Hints.DisassembleExtended(instruction);
            case 0b0_0_0_01 or 0b0_0_1_01:
                return General(instruction);
            case 0b0_0_0_10 or 0b0_0_0_11 or 0b0_0_1_10 or 0b0_0_1_11:
                return RegisterMove(instruction);
            case 0b0_1_0_01:
                return GeneralPair(instruction);
            case 0b0_1_0_10 or 0b0_1_0_11 or 0b0_1_1_10 or 0b0_1_1_11:
                return RegisterPairMove(instruction);
            case 0b1_0_0_00:
                return ChangeTIndexToRegister(instruction);
            case 0b1_0_0_10:
                return ChangeTIndexToImmediate(instruction);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction HintBarrierOrPstate(uint instruction)
    {
        var op1 = instruction.GetBits(16, 3);
        var crn = instruction.GetBits(12, 4);
        var rt = instruction.GetBits(0, 5);

        if (crn == 0b0001 && op1 == 0b011)
            return WithRegisterArgument(instruction);

        if (IsHint(instruction) && (op1 != 0b011 || rt != 0b11111))
            return Arm64Hints.DisassembleExtended(instruction);

        if (rt != 0b11111)
            return Arm64Instruction.Undefined;

        return crn switch
        {
            0b0010 => Arm64Hints.Disassemble(instruction),
            0b0011 when op1 == 0b011 => Arm64Barriers.Disassemble(instruction),
            0b0100 => Arm64Pstate.Disassemble(instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static bool IsHint(uint instruction) => instruction.GetBits(12, 4) == 0b0010;

    //WFET and WFIT (FEAT_WFxT)
    private static Arm64Instruction WithRegisterArgument(uint instruction)
    {
        var mnemonic = instruction.GetBits(5, 7) switch //CRm:op2
        {
            0b0000_000 => Arm64Mnemonic.WFET,
            0b0000_001 => Arm64Mnemonic.WFIT,
            _ => Arm64Mnemonic.INVALID,
        };

        return mnemonic == Arm64Mnemonic.INVALID ? Arm64Instruction.Undefined : Create(mnemonic, Arm64Operand.FromRegister(instruction.GetX(0)));
    }

    private static Arm64Instruction General(uint instruction)
    {
        var op1 = Arm64Operand.FromImmediate(instruction.GetBits(16, 3));
        var crn = GetControlRegister(instruction, 12);
        var crm = GetControlRegister(instruction, 8);
        var op2 = Arm64Operand.FromImmediate(instruction.GetBits(5, 3));
        var rt = instruction.GetX(0);

        if (instruction.TestBit(21)) // SYSL <Xt>, #<op1>, <Cn>, <Cm>, #<op2>
            return Create(Arm64Mnemonic.SYSL, Arm64Operand.FromRegister(rt), op1, crn, crm, op2);

        // SYS #<op1>, <Cn>, <Cm>, #<op2>{, <Xt>}
        return Create(Arm64Mnemonic.SYS, op1, crn, crm, op2, rt == Arm64Register.XZR ? default : Arm64Operand.FromRegister(rt));
    }

    // SYSP #<op1>, <Cn>, <Cm>, #<op2>{, <Xt1>, <Xt2>} (FEAT_SYSINSTR128)
    private static Arm64Instruction GeneralPair(uint instruction)
    {
        var rt = instruction.GetBits(0, 5);
        var hasRegisters = rt != 0b11111;

        if (hasRegisters && !IsFirstOfPair(rt))
            return Arm64Instruction.Undefined;

        return Create(
            Arm64Mnemonic.SYSP,
            Arm64Operand.FromImmediate(instruction.GetBits(16, 3)),
            GetControlRegister(instruction, 12),
            GetControlRegister(instruction, 8),
            Arm64Operand.FromImmediate(instruction.GetBits(5, 3)),
            hasRegisters ? Arm64Operand.FromRegister(instruction.GetX(0)) : default,
            hasRegisters ? Arm64Operand.FromRegister(GetSecondOfPair(rt)) : default);
    }

    private static Arm64Instruction RegisterMove(uint instruction)
    {
        var systemRegister = instruction.GetBits(5, 16); //op0:op1:CRn:CRm:op2, of which the highest bit is always set
        var rt = Arm64Operand.FromRegister(instruction.GetX(0));

        return instruction.TestBit(21)
            ? Create(Arm64Mnemonic.MRS, rt, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.ReadableSystemRegister, systemRegister))
            : Create(Arm64Mnemonic.MSR, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.WritableSystemRegister, systemRegister), rt);
    }

    //MRRS and MSRR (FEAT_SYSREG128)
    private static Arm64Instruction RegisterPairMove(uint instruction)
    {
        var systemRegister = instruction.GetBits(5, 16);
        var rt = instruction.GetBits(0, 5);

        if (!IsFirstOfPair(rt))
            return Arm64Instruction.Undefined;

        var first = Arm64Operand.FromRegister(instruction.GetX(0));
        var second = Arm64Operand.FromRegister(GetSecondOfPair(rt));

        return instruction.TestBit(21)
            ? Create(Arm64Mnemonic.MRRS, first, second, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.ReadableSystemRegister, systemRegister))
            : Create(Arm64Mnemonic.MSRR, Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.WritableSystemRegister, systemRegister), first, second);
    }

    //TCHANGEF and TCHANGEB with a register (FEAT_S1POE2)
    private static Arm64Instruction ChangeTIndexToRegister(uint instruction)
    {
        if (instruction.GetBits(10, 7) != 0)
            return Arm64Instruction.Undefined;

        return ChangeTIndex(instruction, Arm64Operand.FromRegister(instruction.GetX(5)));
    }

    private static Arm64Instruction ChangeTIndexToImmediate(uint instruction) => ChangeTIndex(instruction, Arm64Operand.FromImmediate(instruction.GetBits(5, 7)));

    private static Arm64Instruction ChangeTIndex(uint instruction, Arm64Operand newValue) =>
        Create(instruction.TestBit(18) ? Arm64Mnemonic.TCHANGEB : Arm64Mnemonic.TCHANGEF, Arm64Operand.FromRegister(instruction.GetX(0)), newValue, GetTIndexHint(instruction.TestBit(17)));

    /// <summary>
    /// The optional last operand of the instructions that change TINDEX.
    /// </summary>
    public static Arm64Operand GetTIndexHint(bool isPresent) => isPresent ? Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.TIndexHint, 1) : default;

    /// <summary>
    /// The register that follows <paramref name="rt"/>, or XZR when that is XZR itself.
    /// </summary>
    public static Arm64Register GetSecondOfPair(uint rt) => Arm64Register.X0 + (int)(rt | 1);

    private static bool IsFirstOfPair(uint rt) => (rt & 1) == 0;

    private static Arm64Operand GetControlRegister(uint instruction, int lowestBit) =>
        Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.ControlRegister, instruction.GetBits(lowestBit, 4));

    private static Arm64Instruction Create(Arm64Mnemonic mnemonic, Arm64Operand op0, Arm64Operand op1 = default, Arm64Operand op2 = default, Arm64Operand op3 = default, Arm64Operand op4 = default, Arm64Operand op5 = default) => new()
    {
        Mnemonic = mnemonic,
        MnemonicCategory = Arm64MnemonicCategory.System,
        Op0 = op0,
        Op1 = op1,
        Op2 = op2,
        Op3 = op3,
        Op4 = op4,
        Op5 = op5,
    };
}
