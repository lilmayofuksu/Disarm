namespace Disarm.InternalDisassembly;

/// <summary>
/// How instructions use the condition flags. They count as one register, so one that leaves some of the flags alone also reads them.
/// </summary>
internal static class Arm64FlagsAccess
{
    private const Arm64OperandAccess ReadAndWrite = Arm64OperandAccess.Read | Arm64OperandAccess.Write;

    private const int AllFlags = 0b1111;

    //op0:op1:CRn:CRm:op2 of the system registers that are the flags, or set them to tell if there was a random number
    private const long FlagsRegister = 0b11_011_0100_0010_000;
    private const long RandomNumberRegister = 0b11_011_0010_0100_000;
    private const long ReseededRandomNumberRegister = 0b11_011_0010_0100_001;

    public static Arm64OperandAccess Get(in Arm64Instruction instruction)
    {
        var access = GetByMnemonic(instruction);

        //Conditional branches have their condition in the mnemonic, conditional compares and selects have it as the last operand
        var hasCondition = instruction.HasFlagsConditionInMnemonic || instruction.FinalOpConditionCode != Arm64ConditionCode.NONE;
        return hasCondition ? access | Arm64OperandAccess.Read : access;
    }

    private static Arm64OperandAccess GetByMnemonic(in Arm64Instruction instruction)
    {
        switch (instruction.Mnemonic)
        {
            case Arm64Mnemonic.ADC or Arm64Mnemonic.SBC or Arm64Mnemonic.NGC:
            //The main part and the epilogue continue with what the prologue left in the flags
            case >= Arm64Mnemonic.CPYE and <= Arm64Mnemonic.CPYEWTWN:
            case >= Arm64Mnemonic.CPYM and <= Arm64Mnemonic.CPYMWTWN:
            case >= Arm64Mnemonic.CPYFE and <= Arm64Mnemonic.CPYFEWTWN:
            case >= Arm64Mnemonic.CPYFM and <= Arm64Mnemonic.CPYFMWTWN:
            case >= Arm64Mnemonic.SETE and <= Arm64Mnemonic.SETETN:
            case >= Arm64Mnemonic.SETM and <= Arm64Mnemonic.SETMTN:
            case >= Arm64Mnemonic.SETGE and <= Arm64Mnemonic.SETGETN:
            case >= Arm64Mnemonic.SETGM and <= Arm64Mnemonic.SETGMTN:
            case >= Arm64Mnemonic.SETGOE and <= Arm64Mnemonic.SETGOETN:
            case >= Arm64Mnemonic.SETGOM and <= Arm64Mnemonic.SETGOMTN:
                return Arm64OperandAccess.Read;

            case Arm64Mnemonic.ADDS or Arm64Mnemonic.SUBS or Arm64Mnemonic.NEGS or Arm64Mnemonic.CMP or Arm64Mnemonic.CMN or Arm64Mnemonic.SUBPS or Arm64Mnemonic.CMPP:
            case Arm64Mnemonic.CCMP or Arm64Mnemonic.CCMN or Arm64Mnemonic.FCCMP or Arm64Mnemonic.FCCMPE or Arm64Mnemonic.FCMP or Arm64Mnemonic.FCMPE or Arm64Mnemonic.FJCVTZS:
            //Bitwise operations on general registers and on predicates
            case Arm64Mnemonic.ANDS or Arm64Mnemonic.BICS or Arm64Mnemonic.TST or Arm64Mnemonic.EORS or Arm64Mnemonic.ORRS or Arm64Mnemonic.ORNS:
            case Arm64Mnemonic.NANDS or Arm64Mnemonic.NORS or Arm64Mnemonic.NOTS or Arm64Mnemonic.MOVS:
            //Other instructions that make a predicate
            case Arm64Mnemonic.BRKAS or Arm64Mnemonic.BRKBS or Arm64Mnemonic.BRKNS or Arm64Mnemonic.BRKPAS or Arm64Mnemonic.BRKPBS:
            case Arm64Mnemonic.PTEST or Arm64Mnemonic.PTRUES or Arm64Mnemonic.PFIRST or Arm64Mnemonic.PNEXT or Arm64Mnemonic.RDFFRS or Arm64Mnemonic.MATCH or Arm64Mnemonic.NMATCH:
            case Arm64Mnemonic.CMPEQ or Arm64Mnemonic.CMPNE or Arm64Mnemonic.CMPGE or Arm64Mnemonic.CMPGT or Arm64Mnemonic.CMPLE or Arm64Mnemonic.CMPLT:
            case Arm64Mnemonic.CMPHS or Arm64Mnemonic.CMPHI or Arm64Mnemonic.CMPLS or Arm64Mnemonic.CMPLO:
            case Arm64Mnemonic.WHILEGE or Arm64Mnemonic.WHILEGT or Arm64Mnemonic.WHILELE or Arm64Mnemonic.WHILELT or Arm64Mnemonic.WHILERW or Arm64Mnemonic.WHILEWR:
            case Arm64Mnemonic.WHILEHS or Arm64Mnemonic.WHILEHI or Arm64Mnemonic.WHILELS or Arm64Mnemonic.WHILELO:
            //The prologues of memory copies and sets
            case >= Arm64Mnemonic.CPYP and <= Arm64Mnemonic.CPYPWTWN:
            case >= Arm64Mnemonic.CPYFP and <= Arm64Mnemonic.CPYFPWTWN:
            case >= Arm64Mnemonic.SETP and <= Arm64Mnemonic.SETPTN:
            case >= Arm64Mnemonic.SETGP and <= Arm64Mnemonic.SETGPTN:
            case >= Arm64Mnemonic.SETGOP and <= Arm64Mnemonic.SETGOPTN:
            //All of the checked atomic operations, which report the outcome
            case >= Arm64Mnemonic.RCWCAS and <= Arm64Mnemonic.RCWSWPPL:
            //These restore PSTATE. TEXIT returns from something like an exception, so it's assumed to do the same.
            case Arm64Mnemonic.ERET or Arm64Mnemonic.ERETAA or Arm64Mnemonic.ERETAB or Arm64Mnemonic.DRPS or Arm64Mnemonic.TEXIT:
                return Arm64OperandAccess.Write;

            case Arm64Mnemonic.ADCS or Arm64Mnemonic.SBCS or Arm64Mnemonic.NGCS:
            case Arm64Mnemonic.CFINV or Arm64Mnemonic.AXFLAG or Arm64Mnemonic.XAFLAG:
            //These leave at least the carry flag alone
            case Arm64Mnemonic.SETF8 or Arm64Mnemonic.SETF16 or Arm64Mnemonic.CTERMEQ or Arm64Mnemonic.CTERMNE:
                return ReadAndWrite;

            case Arm64Mnemonic.RMIF:
                return instruction.Op2Imm == AllFlags ? Arm64OperandAccess.Write : ReadAndWrite;

            case Arm64Mnemonic.MSR:
                return IsSystemRegister(instruction.Op0, FlagsRegister) ? Arm64OperandAccess.Write : Arm64OperandAccess.None;

            case Arm64Mnemonic.MRS when IsSystemRegister(instruction.Op1, FlagsRegister):
                return Arm64OperandAccess.Read;

            case Arm64Mnemonic.MRS when IsSystemRegister(instruction.Op1, RandomNumberRegister) || IsSystemRegister(instruction.Op1, ReseededRandomNumberRegister):
                return Arm64OperandAccess.Write;

            default:
                return Arm64OperandAccess.None;
        }
    }

    private static bool IsSystemRegister(in Arm64Operand operand, long encoding) =>
        operand.NamedImmediateKind is Arm64NamedImmediateKind.ReadableSystemRegister or Arm64NamedImmediateKind.WritableSystemRegister && operand.Immediate == encoding;
}
