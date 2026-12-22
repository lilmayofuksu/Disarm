namespace Disarm.InternalDisassembly;

/// <summary>
/// SVE compares, predicates and immediate arithmetic (top bytes 0x24 and 0x25).
/// </summary>
internal static class Arm64SvePredicate
{
    private const int AllElementsPattern = 31;

    //Indexed by op:S:o2:o3
    private static readonly Arm64Mnemonic[] LogicalMnemonics =
    {
        Arm64Mnemonic.AND, Arm64Mnemonic.BIC, Arm64Mnemonic.EOR, Arm64Mnemonic.SEL,
        Arm64Mnemonic.ANDS, Arm64Mnemonic.BICS, Arm64Mnemonic.EORS, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.ORR, Arm64Mnemonic.ORN, Arm64Mnemonic.NOR, Arm64Mnemonic.NAND,
        Arm64Mnemonic.ORRS, Arm64Mnemonic.ORNS, Arm64Mnemonic.NORS, Arm64Mnemonic.NANDS,
    };

    public static Arm64Instruction Disassemble(uint instruction)
    {
        if (!instruction.TestBit(24))
            return Arm64SvePredicateCompares.DisassembleUnsignedAndVectorCompare(instruction);

        if (!instruction.TestBit(21))
        {
            if (!instruction.TestBit(14))
                return Arm64SvePredicateCompares.DisassembleSignedImmediateCompare(instruction);

            return (instruction.TestBit(15), instruction.TestBit(20)) switch
            {
                (false, false) => DisassembleLogical(instruction),
                (false, true) => DisassemblePartitionBreak(instruction),
                (true, false) => DisassemblePropagatingBreak(instruction),
                (true, true) => DisassembleMiscellaneous(instruction),
            };
        }

        return instruction.GetBits(14, 2) switch
        {
            0b00 => Arm64SvePredicateCompares.DisassembleScalarCompare(instruction),
            0b01 when instruction.TestBit(4) => DisassemblePredicatePairOrCounter(instruction),
            0b01 => DisassemblePredicateSelect(instruction),
            0b10 => Arm64SvePredicateArithmetic.DisassembleCount(instruction),
            _ => Arm64SvePredicateArithmetic.DisassembleImmediate(instruction),
        };
    }

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        switch (instruction.Mnemonic)
        {
            //AND(S) Pd.B, Pg/Z, Pn.B, Pn.B => MOV(S) Pd.B, Pg/Z, Pn.B
            case Arm64Mnemonic.AND or Arm64Mnemonic.ANDS when instruction.Op2Reg == instruction.Op3Reg:
                instruction.Mnemonic = instruction.Mnemonic == Arm64Mnemonic.AND ? Arm64Mnemonic.MOV : Arm64Mnemonic.MOVS;
                instruction.Op3 = default;
                break;

            //EOR(S) Pd.B, Pg/Z, Pn.B, Pg.B => NOT(S) Pd.B, Pg/Z, Pn.B
            case Arm64Mnemonic.EOR or Arm64Mnemonic.EORS when instruction.Op1Reg == instruction.Op3Reg:
                instruction.Mnemonic = instruction.Mnemonic == Arm64Mnemonic.EOR ? Arm64Mnemonic.NOT : Arm64Mnemonic.NOTS;
                instruction.Op3 = default;
                break;

            //ORR(S) Pd.B, Pn/Z, Pn.B, Pn.B => MOV(S) Pd.B, Pn.B
            case Arm64Mnemonic.ORR or Arm64Mnemonic.ORRS when instruction.Op1Reg == instruction.Op2Reg && instruction.Op2Reg == instruction.Op3Reg:
                instruction.Mnemonic = instruction.Mnemonic == Arm64Mnemonic.ORR ? Arm64Mnemonic.MOV : Arm64Mnemonic.MOVS;
                instruction.Op1 = instruction.Op2;
                instruction.Op2 = default;
                instruction.Op3 = default;
                break;

            //SEL Pd.B, Pg, Pn.B, Pd.B => MOV Pd.B, Pg/M, Pn.B
            case Arm64Mnemonic.SEL when instruction.Op0Reg == instruction.Op3Reg:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                instruction.Op1 = Arm64Operand.FromPredicate(instruction.Op1Reg, Arm64PredicateMode.Merging);
                instruction.Op3 = default;
                break;

            case Arm64Mnemonic.DUP:
                instruction.Mnemonic = Arm64Mnemonic.MOV;
                break;

            case Arm64Mnemonic.FDUP:
                instruction.Mnemonic = Arm64Mnemonic.FMOV;
                break;
        }
    }

    private static Arm64Instruction DisassembleLogical(uint instruction)
    {
        var mnemonic = LogicalMnemonics[instruction.GetBits(22, 2) << 2 | instruction.GetBits(9, 1) << 1 | instruction.GetBits(4, 1)];
        if (mnemonic == Arm64Mnemonic.INVALID)
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetBytePredicate(instruction, 0),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 4), mnemonic == Arm64Mnemonic.SEL ? Arm64PredicateMode.None : Arm64PredicateMode.Zeroing),
            Op2 = GetBytePredicate(instruction, 5),
            Op3 = GetBytePredicate(instruction, 16),
        };
    }

    /// <summary>
    /// BRKA, BRKB and BRKN
    /// </summary>
    private static Arm64Instruction DisassemblePartitionBreak(uint instruction)
    {
        var setsFlags = instruction.TestBit(22);
        var isMerging = instruction.TestBit(4);

        //Only the breaks that zero inactive elements can set the flags
        if (instruction.TestBit(9) || isMerging && setsFlags)
            return Arm64Instruction.Undefined;

        var breaksBefore = instruction.TestBit(23);
        var result = new Arm64Instruction
        {
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetBytePredicate(instruction, 0),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 4), isMerging ? Arm64PredicateMode.Merging : Arm64PredicateMode.Zeroing),
            Op2 = GetBytePredicate(instruction, 5),
        };

        switch (instruction.GetBits(16, 4))
        {
            case 0b0000 when breaksBefore:
                result.Mnemonic = setsFlags ? Arm64Mnemonic.BRKBS : Arm64Mnemonic.BRKB;
                return result;
            case 0b0000:
                result.Mnemonic = setsFlags ? Arm64Mnemonic.BRKAS : Arm64Mnemonic.BRKA;
                return result;
            case 0b1000 when !breaksBefore && !isMerging:
                result.Mnemonic = setsFlags ? Arm64Mnemonic.BRKNS : Arm64Mnemonic.BRKN;
                result.Op3 = result.Op0;
                return result;
            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// BRKPA and BRKPB
    /// </summary>
    private static Arm64Instruction DisassemblePropagatingBreak(uint instruction)
    {
        if (instruction.TestBit(23) || instruction.TestBit(9))
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = (instruction.TestBit(4), instruction.TestBit(22)) switch
            {
                (false, false) => Arm64Mnemonic.BRKPA,
                (false, true) => Arm64Mnemonic.BRKPAS,
                (true, false) => Arm64Mnemonic.BRKPB,
                (true, true) => Arm64Mnemonic.BRKPBS,
            },
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = GetBytePredicate(instruction, 0),
            Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(10, 4), Arm64PredicateMode.Zeroing),
            Op2 = GetBytePredicate(instruction, 5),
            Op3 = GetBytePredicate(instruction, 16),
        };
    }

    /// <summary>
    /// The instructions that initialize, test and step through a predicate
    /// </summary>
    private static Arm64Instruction DisassembleMiscellaneous(uint instruction)
    {
        if (instruction.TestBit(4))
            return Arm64Instruction.Undefined;

        var size = instruction.GetBits(22, 2);
        var arrangement = Arm64SveUtils.ToArrangement(size);

        switch (instruction.GetBits(16, 4), instruction.GetBits(10, 4))
        {
            case (0b0000, _) when size == 0b01 && !instruction.TestBit(9) && instruction.GetBits(0, 4) == 0:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PTEST,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(10, 4)),
                    Op1 = GetBytePredicate(instruction, 5),
                };

            case (0b1000, 0b0000) when size == 0b01 && !instruction.TestBit(9):
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PFIRST,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetBytePredicate(instruction, 0),
                    Op1 = Arm64Operand.FromRegister(instruction.GetPredicate(5, 4)),
                    Op2 = GetBytePredicate(instruction, 0),
                };

            case (0b1001, 0b0001) when !instruction.TestBit(9):
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PNEXT,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), arrangement),
                    Op1 = Arm64Operand.FromRegister(instruction.GetPredicate(5, 4)),
                    Op2 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), arrangement),
                };

            case (0b1000 or 0b1001, 0b1000):
            {
                var result = new Arm64Instruction
                {
                    Mnemonic = instruction.TestBit(16) ? Arm64Mnemonic.PTRUES : Arm64Mnemonic.PTRUE,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), arrangement),
                };

                //All elements are the default, which is left out
                var pattern = instruction.GetBits(5, 5);
                if (pattern != AllElementsPattern)
                    result.Op1 = Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.SvePredicatePattern, pattern);

                return result;
            }

            case (0b1000, 0b1001) when size == 0b00 && instruction.GetBits(5, 5) == 0:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PFALSE,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetBytePredicate(instruction, 0),
                };

            case (0b1000, 0b1100) when !instruction.TestBit(23) && !instruction.TestBit(9):
                return new()
                {
                    Mnemonic = instruction.TestBit(22) ? Arm64Mnemonic.RDFFRS : Arm64Mnemonic.RDFFR,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetBytePredicate(instruction, 0),
                    Op1 = Arm64Operand.FromPredicate(instruction.GetPredicate(5, 4), Arm64PredicateMode.Zeroing),
                };

            case (0b1001, 0b1100) when size == 0b00 && instruction.GetBits(5, 5) == 0:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.RDFFR,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = GetBytePredicate(instruction, 0),
                };

            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassemblePredicateSelect(uint instruction)
    {
        if (instruction.TestBit(9))
            return Arm64Instruction.Undefined;

        //The lowest set bit of tsz gives the element size, the bits above it are the index
        var indexAndSize = instruction.GetBits(22, 2) << 3 | instruction.GetBits(18, 3);
        uint size;
        if (indexAndSize.TestBit(0))
            size = 0;
        else if (indexAndSize.TestBit(1))
            size = 1;
        else if (indexAndSize.TestBit(2))
            size = 2;
        else if (indexAndSize.TestBit(3))
            size = 3;
        else
            return Arm64Instruction.Undefined;

        return new()
        {
            Mnemonic = Arm64Mnemonic.PSEL,
            MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
            Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4)),
            Op1 = Arm64Operand.FromRegister(instruction.GetPredicate(10, 4)),
            Op2 = new()
            {
                Kind = Arm64OperandKind.Slice,
                Register = instruction.GetPredicate(5, 4),
                Arrangement = Arm64SveUtils.ToArrangement(size),
                IndexRegister = Arm64Register.W12 + (int)instruction.GetBits(16, 2),
                Immediate = indexAndSize >> (int)(size + 1),
            },
        };
    }

    /// <summary>
    /// The instructions that write a pair of predicates or a predicate-as-counter
    /// </summary>
    private static Arm64Instruction DisassemblePredicatePairOrCounter(uint instruction)
    {
        if (instruction.GetBits(12, 2) != 0b11)
            return Arm64SvePredicateCompares.DisassembleScalarCompareToPairOrCounter(instruction);

        if (instruction.GetBits(16, 5) != 0)
            return Arm64Instruction.Undefined;

        var arrangement = Arm64SveUtils.ToArrangement(instruction.GetBits(22, 2));

        switch (instruction.GetBits(10, 2))
        {
            case 0b00:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PEXT,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(instruction.GetPredicate(0, 4), arrangement),
                    Op1 = Arm64Operand.FromElement(GetHighPredicateAsCounter(instruction, 5), Arm64ArrangementSpecifier.None, (int)instruction.GetBits(8, 2)),
                };

            case 0b01 when !instruction.TestBit(9):
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PEXT,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegisterList(instruction.GetPredicate(0, 4), 2, arrangement),
                    Op1 = Arm64Operand.FromElement(GetHighPredicateAsCounter(instruction, 5), Arm64ArrangementSpecifier.None, (int)instruction.GetBits(8, 1)),
                };

            case 0b10 when instruction.GetBits(3, 7) == 0b0000010:
                return new()
                {
                    Mnemonic = Arm64Mnemonic.PTRUE,
                    MnemonicCategory = Arm64MnemonicCategory.ScalableVectorExtension,
                    Op0 = Arm64Operand.FromRegister(GetHighPredicateAsCounter(instruction, 0), arrangement),
                };

            default:
                return Arm64Instruction.Undefined;
        }
    }

    /// <summary>
    /// Reads a register of 3 bits, which can only be one of PN8 to PN15.
    /// </summary>
    public static Arm64Register GetHighPredicateAsCounter(uint instruction, int lowestBit) => Arm64Register.PN8 + (int)instruction.GetBits(lowestBit, 3);

    /// <summary>
    /// How many vectors a predicate-as-counter covers, VLx2 or VLx4.
    /// </summary>
    public static Arm64Operand GetVectorLengthMultiplier(uint instruction, int bit) =>
        Arm64Operand.FromNamedImmediate(Arm64NamedImmediateKind.VectorLengthMultiplier, instruction.TestBit(bit) ? 4 : 2);

    private static Arm64Operand GetBytePredicate(uint instruction, int lowestBit) =>
        Arm64Operand.FromRegister(instruction.GetPredicate(lowestBit, 4), Arm64ArrangementSpecifier.B);
}
