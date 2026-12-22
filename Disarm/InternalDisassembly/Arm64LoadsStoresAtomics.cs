namespace Disarm.InternalDisassembly;

/// <summary>
/// Atomic operations on memory, including compare and swap and the checked (RCW) ones on translation tables, and the 64-byte loads and stores.
/// </summary>
internal static partial class Arm64LoadsStores
{
    private const uint AtomicOrderCount = 4;
    private const uint AtomicSizeCount = 3;

    //All of these have their orders in columns: none, release, acquire, and both. The rows with sizes go from a byte to a register.
    private static readonly Arm64Mnemonic[] AtomicMnemonics =
    {
        Arm64Mnemonic.LDADDB, Arm64Mnemonic.LDADDLB, Arm64Mnemonic.LDADDAB, Arm64Mnemonic.LDADDALB,
        Arm64Mnemonic.LDADDH, Arm64Mnemonic.LDADDLH, Arm64Mnemonic.LDADDAH, Arm64Mnemonic.LDADDALH,
        Arm64Mnemonic.LDADD, Arm64Mnemonic.LDADDL, Arm64Mnemonic.LDADDA, Arm64Mnemonic.LDADDAL,
        Arm64Mnemonic.LDCLRB, Arm64Mnemonic.LDCLRLB, Arm64Mnemonic.LDCLRAB, Arm64Mnemonic.LDCLRALB,
        Arm64Mnemonic.LDCLRH, Arm64Mnemonic.LDCLRLH, Arm64Mnemonic.LDCLRAH, Arm64Mnemonic.LDCLRALH,
        Arm64Mnemonic.LDCLR, Arm64Mnemonic.LDCLRL, Arm64Mnemonic.LDCLRA, Arm64Mnemonic.LDCLRAL,
        Arm64Mnemonic.LDEORB, Arm64Mnemonic.LDEORLB, Arm64Mnemonic.LDEORAB, Arm64Mnemonic.LDEORALB,
        Arm64Mnemonic.LDEORH, Arm64Mnemonic.LDEORLH, Arm64Mnemonic.LDEORAH, Arm64Mnemonic.LDEORALH,
        Arm64Mnemonic.LDEOR, Arm64Mnemonic.LDEORL, Arm64Mnemonic.LDEORA, Arm64Mnemonic.LDEORAL,
        Arm64Mnemonic.LDSETB, Arm64Mnemonic.LDSETLB, Arm64Mnemonic.LDSETAB, Arm64Mnemonic.LDSETALB,
        Arm64Mnemonic.LDSETH, Arm64Mnemonic.LDSETLH, Arm64Mnemonic.LDSETAH, Arm64Mnemonic.LDSETALH,
        Arm64Mnemonic.LDSET, Arm64Mnemonic.LDSETL, Arm64Mnemonic.LDSETA, Arm64Mnemonic.LDSETAL,
        Arm64Mnemonic.LDSMAXB, Arm64Mnemonic.LDSMAXLB, Arm64Mnemonic.LDSMAXAB, Arm64Mnemonic.LDSMAXALB,
        Arm64Mnemonic.LDSMAXH, Arm64Mnemonic.LDSMAXLH, Arm64Mnemonic.LDSMAXAH, Arm64Mnemonic.LDSMAXALH,
        Arm64Mnemonic.LDSMAX, Arm64Mnemonic.LDSMAXL, Arm64Mnemonic.LDSMAXA, Arm64Mnemonic.LDSMAXAL,
        Arm64Mnemonic.LDSMINB, Arm64Mnemonic.LDSMINLB, Arm64Mnemonic.LDSMINAB, Arm64Mnemonic.LDSMINALB,
        Arm64Mnemonic.LDSMINH, Arm64Mnemonic.LDSMINLH, Arm64Mnemonic.LDSMINAH, Arm64Mnemonic.LDSMINALH,
        Arm64Mnemonic.LDSMIN, Arm64Mnemonic.LDSMINL, Arm64Mnemonic.LDSMINA, Arm64Mnemonic.LDSMINAL,
        Arm64Mnemonic.LDUMAXB, Arm64Mnemonic.LDUMAXLB, Arm64Mnemonic.LDUMAXAB, Arm64Mnemonic.LDUMAXALB,
        Arm64Mnemonic.LDUMAXH, Arm64Mnemonic.LDUMAXLH, Arm64Mnemonic.LDUMAXAH, Arm64Mnemonic.LDUMAXALH,
        Arm64Mnemonic.LDUMAX, Arm64Mnemonic.LDUMAXL, Arm64Mnemonic.LDUMAXA, Arm64Mnemonic.LDUMAXAL,
        Arm64Mnemonic.LDUMINB, Arm64Mnemonic.LDUMINLB, Arm64Mnemonic.LDUMINAB, Arm64Mnemonic.LDUMINALB,
        Arm64Mnemonic.LDUMINH, Arm64Mnemonic.LDUMINLH, Arm64Mnemonic.LDUMINAH, Arm64Mnemonic.LDUMINALH,
        Arm64Mnemonic.LDUMIN, Arm64Mnemonic.LDUMINL, Arm64Mnemonic.LDUMINA, Arm64Mnemonic.LDUMINAL,
        Arm64Mnemonic.SWPB, Arm64Mnemonic.SWPLB, Arm64Mnemonic.SWPAB, Arm64Mnemonic.SWPALB,
        Arm64Mnemonic.SWPH, Arm64Mnemonic.SWPLH, Arm64Mnemonic.SWPAH, Arm64Mnemonic.SWPALH,
        Arm64Mnemonic.SWP, Arm64Mnemonic.SWPL, Arm64Mnemonic.SWPA, Arm64Mnemonic.SWPAL,
    };

    private static readonly Arm64Mnemonic[] CompareAndSwapMnemonics =
    {
        Arm64Mnemonic.CASB, Arm64Mnemonic.CASLB, Arm64Mnemonic.CASAB, Arm64Mnemonic.CASALB,
        Arm64Mnemonic.CASH, Arm64Mnemonic.CASLH, Arm64Mnemonic.CASAH, Arm64Mnemonic.CASALH,
        Arm64Mnemonic.CAS, Arm64Mnemonic.CASL, Arm64Mnemonic.CASA, Arm64Mnemonic.CASAL,
    };

    private static readonly Arm64Mnemonic[] CompareAndSwapPairMnemonics =
    {
        Arm64Mnemonic.CASP, Arm64Mnemonic.CASPL, Arm64Mnemonic.CASPA, Arm64Mnemonic.CASPAL,
    };

    //The second half of these is the S bit, which also checks the software-managed state
    private static readonly Arm64Mnemonic[] CheckedMnemonics =
    {
        Arm64Mnemonic.RCWCLR, Arm64Mnemonic.RCWCLRL, Arm64Mnemonic.RCWCLRA, Arm64Mnemonic.RCWCLRAL,
        Arm64Mnemonic.RCWSWP, Arm64Mnemonic.RCWSWPL, Arm64Mnemonic.RCWSWPA, Arm64Mnemonic.RCWSWPAL,
        Arm64Mnemonic.RCWSET, Arm64Mnemonic.RCWSETL, Arm64Mnemonic.RCWSETA, Arm64Mnemonic.RCWSETAL,
        Arm64Mnemonic.RCWSCLR, Arm64Mnemonic.RCWSCLRL, Arm64Mnemonic.RCWSCLRA, Arm64Mnemonic.RCWSCLRAL,
        Arm64Mnemonic.RCWSSWP, Arm64Mnemonic.RCWSSWPL, Arm64Mnemonic.RCWSSWPA, Arm64Mnemonic.RCWSSWPAL,
        Arm64Mnemonic.RCWSSET, Arm64Mnemonic.RCWSSETL, Arm64Mnemonic.RCWSSETA, Arm64Mnemonic.RCWSSETAL,
    };

    private static readonly Arm64Mnemonic[] CheckedPairMnemonics =
    {
        Arm64Mnemonic.RCWCLRP, Arm64Mnemonic.RCWCLRPL, Arm64Mnemonic.RCWCLRPA, Arm64Mnemonic.RCWCLRPAL,
        Arm64Mnemonic.RCWSWPP, Arm64Mnemonic.RCWSWPPL, Arm64Mnemonic.RCWSWPPA, Arm64Mnemonic.RCWSWPPAL,
        Arm64Mnemonic.RCWSETP, Arm64Mnemonic.RCWSETPL, Arm64Mnemonic.RCWSETPA, Arm64Mnemonic.RCWSETPAL,
        Arm64Mnemonic.RCWSCLRP, Arm64Mnemonic.RCWSCLRPL, Arm64Mnemonic.RCWSCLRPA, Arm64Mnemonic.RCWSCLRPAL,
        Arm64Mnemonic.RCWSSWPP, Arm64Mnemonic.RCWSSWPPL, Arm64Mnemonic.RCWSSWPPA, Arm64Mnemonic.RCWSSWPPAL,
        Arm64Mnemonic.RCWSSETP, Arm64Mnemonic.RCWSSETPL, Arm64Mnemonic.RCWSSETPA, Arm64Mnemonic.RCWSSETPAL,
    };

    private static readonly Arm64Mnemonic[] CheckedCompareAndSwapMnemonics =
    {
        Arm64Mnemonic.RCWCAS, Arm64Mnemonic.RCWCASL, Arm64Mnemonic.RCWCASA, Arm64Mnemonic.RCWCASAL,
        Arm64Mnemonic.RCWSCAS, Arm64Mnemonic.RCWSCASL, Arm64Mnemonic.RCWSCASA, Arm64Mnemonic.RCWSCASAL,
    };

    private static readonly Arm64Mnemonic[] CheckedCompareAndSwapPairMnemonics =
    {
        Arm64Mnemonic.RCWCASP, Arm64Mnemonic.RCWCASPL, Arm64Mnemonic.RCWCASPA, Arm64Mnemonic.RCWCASPAL,
        Arm64Mnemonic.RCWSCASP, Arm64Mnemonic.RCWSCASPL, Arm64Mnemonic.RCWSCASPA, Arm64Mnemonic.RCWSCASPAL,
    };

    private static readonly Arm64Mnemonic[] AtomicPairMnemonics =
    {
        Arm64Mnemonic.LDCLRP, Arm64Mnemonic.LDCLRPL, Arm64Mnemonic.LDCLRPA, Arm64Mnemonic.LDCLRPAL,
        Arm64Mnemonic.LDSETP, Arm64Mnemonic.LDSETPL, Arm64Mnemonic.LDSETPA, Arm64Mnemonic.LDSETPAL,
        Arm64Mnemonic.SWPP, Arm64Mnemonic.SWPPL, Arm64Mnemonic.SWPPA, Arm64Mnemonic.SWPPAL,
    };

    //By operation, for brain floating-point numbers and for all others
    private static readonly Arm64Mnemonic[] FloatingPointAtomicMnemonics =
    {
        Arm64Mnemonic.LDBFADD, Arm64Mnemonic.LDBFADDL, Arm64Mnemonic.LDBFADDA, Arm64Mnemonic.LDBFADDAL,
        Arm64Mnemonic.LDFADD, Arm64Mnemonic.LDFADDL, Arm64Mnemonic.LDFADDA, Arm64Mnemonic.LDFADDAL,
        Arm64Mnemonic.LDBFMAX, Arm64Mnemonic.LDBFMAXL, Arm64Mnemonic.LDBFMAXA, Arm64Mnemonic.LDBFMAXAL,
        Arm64Mnemonic.LDFMAX, Arm64Mnemonic.LDFMAXL, Arm64Mnemonic.LDFMAXA, Arm64Mnemonic.LDFMAXAL,
        Arm64Mnemonic.LDBFMIN, Arm64Mnemonic.LDBFMINL, Arm64Mnemonic.LDBFMINA, Arm64Mnemonic.LDBFMINAL,
        Arm64Mnemonic.LDFMIN, Arm64Mnemonic.LDFMINL, Arm64Mnemonic.LDFMINA, Arm64Mnemonic.LDFMINAL,
        Arm64Mnemonic.LDBFMAXNM, Arm64Mnemonic.LDBFMAXNML, Arm64Mnemonic.LDBFMAXNMA, Arm64Mnemonic.LDBFMAXNMAL,
        Arm64Mnemonic.LDFMAXNM, Arm64Mnemonic.LDFMAXNML, Arm64Mnemonic.LDFMAXNMA, Arm64Mnemonic.LDFMAXNMAL,
        Arm64Mnemonic.LDBFMINNM, Arm64Mnemonic.LDBFMINNML, Arm64Mnemonic.LDBFMINNMA, Arm64Mnemonic.LDBFMINNMAL,
        Arm64Mnemonic.LDFMINNM, Arm64Mnemonic.LDFMINNML, Arm64Mnemonic.LDFMINNMA, Arm64Mnemonic.LDFMINNMAL,
    };

    //The same without a result. These are never ordered as an acquire.
    private static readonly Arm64Mnemonic[] FloatingPointAtomicStoreMnemonics =
    {
        Arm64Mnemonic.STBFADD, Arm64Mnemonic.STBFADDL,
        Arm64Mnemonic.STFADD, Arm64Mnemonic.STFADDL,
        Arm64Mnemonic.STBFMAX, Arm64Mnemonic.STBFMAXL,
        Arm64Mnemonic.STFMAX, Arm64Mnemonic.STFMAXL,
        Arm64Mnemonic.STBFMIN, Arm64Mnemonic.STBFMINL,
        Arm64Mnemonic.STFMIN, Arm64Mnemonic.STFMINL,
        Arm64Mnemonic.STBFMAXNM, Arm64Mnemonic.STBFMAXNML,
        Arm64Mnemonic.STFMAXNM, Arm64Mnemonic.STFMAXNML,
        Arm64Mnemonic.STBFMINNM, Arm64Mnemonic.STBFMINNML,
        Arm64Mnemonic.STFMINNM, Arm64Mnemonic.STFMINNML,
    };

    private static Arm64Instruction AtomicMemoryOperation(uint instruction)
    {
        var operation = instruction.GetBits(12, 4);
        if (operation > 0b1000)
            return CheckedOrSpecialAtomicOperation(instruction, operation);

        var mnemonic = AtomicMnemonics[(operation * AtomicSizeCount + GetAtomicSizeIndex(instruction)) * AtomicOrderCount + instruction.GetBits(22, 2)];
        return CreateTransfer(mnemonic, GetRegisterOfSize(instruction, 16), GetRegisterOfSize(instruction, 0), instruction);
    }

    private static Arm64Instruction CheckedOrSpecialAtomicOperation(uint instruction, uint operation)
    {
        var size = instruction.GetBits(30, 2);
        var order = instruction.GetBits(22, 2);
        var isSecondRegisterUnused = instruction.GetBits(16, 5) == 0b11111;

        if (operation == 0b1100 && order == 0b10)
        {
            var mnemonic = size switch
            {
                0b00 => Arm64Mnemonic.LDAPRB,
                0b01 => Arm64Mnemonic.LDAPRH,
                _ => Arm64Mnemonic.LDAPR,
            };
            return CreateTransfer(mnemonic, Arm64Operand.FromRegister(GetRegisterOfSize(instruction, 0)), instruction);
        }

        if (size == 0b11)
        {
            //The data is in eight registers from Xt on
            var number = instruction.GetBits(0, 5);
            var isUndefined = order != 0 || number > 22 || number.TestBit(0);
            if (isUndefined)
                return Arm64Instruction.Undefined;

            var first = instruction.GetX(0);
            return operation switch
            {
                0b1001 when isSecondRegisterUnused => CreateTransfer(Arm64Mnemonic.ST64B, Arm64Operand.FromRegister(first), instruction),
                0b1010 => CreateTransfer(Arm64Mnemonic.ST64BV0, instruction.GetX(16), first, instruction),
                0b1011 => CreateTransfer(Arm64Mnemonic.ST64BV, instruction.GetX(16), first, instruction),
                0b1101 when isSecondRegisterUnused => CreateTransfer(Arm64Mnemonic.LD64B, Arm64Operand.FromRegister(first), instruction),
                _ => Arm64Instruction.Undefined,
            };
        }

        if (size.TestBit(1) || operation > 0b1011)
            return Arm64Instruction.Undefined;

        return CreateTransfer(CheckedMnemonics[GetCheckedIndex(size, operation, order)], instruction.GetX(16), instruction.GetX(0), instruction);
    }

    private static Arm64Instruction FloatingPointAtomicOperation(uint instruction)
    {
        var size = instruction.GetBits(30, 2);
        var order = instruction.GetBits(22, 2);
        var operation = instruction.GetBits(12, 3);

        if (operation is 0b001 or 0b010 or 0b011)
            return Arm64Instruction.Undefined;

        //Brain floating-point numbers have the size a byte would have
        var firstRegister = size switch
        {
            0b10 => Arm64Register.S0,
            0b11 => Arm64Register.D0,
            _ => Arm64Register.H0,
        };
        var operationIndex = operation == 0 ? 0 : operation - 3;
        var row = 2 * operationIndex + Math.Min(size, 1);
        var operand = firstRegister + (int)instruction.GetBits(16, 5);

        if (!instruction.TestBit(15))
            return CreateTransfer(FloatingPointAtomicMnemonics[row * AtomicOrderCount + order], operand, firstRegister + (int)instruction.GetBits(0, 5), instruction);

        if (order.TestBit(1) || instruction.GetBits(0, 5) != 0b11111)
            return Arm64Instruction.Undefined;

        return CreateTransfer(FloatingPointAtomicStoreMnemonics[row * 2 + order], Arm64Operand.FromRegister(operand), instruction);
    }

    private static Arm64Instruction AtomicPair(uint instruction)
    {
        var size = instruction.GetBits(30, 2);
        var order = instruction.GetBits(22, 2);
        var operation = instruction.GetBits(12, 4);
        var first = instruction.GetX(0);
        var second = instruction.GetX(16);

        if (first == Arm64Register.XZR || second == Arm64Register.XZR)
            return Arm64Instruction.Undefined;

        if (operation is 0b1001 or 0b1010 or 0b1011)
            return CreateTransfer(CheckedPairMnemonics[GetCheckedIndex(size, operation, order)], first, second, instruction);

        if (size != 0)
            return Arm64Instruction.Undefined;

        return operation switch
        {
            0b0001 => CreateTransfer(AtomicPairMnemonics[order], first, second, instruction),
            0b0011 => CreateTransfer(AtomicPairMnemonics[AtomicOrderCount + order], first, second, instruction),
            0b1000 => CreateTransfer(AtomicPairMnemonics[2 * AtomicOrderCount + order], first, second, instruction),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction CompareAndSwap(uint instruction)
    {
        if (instruction.GetBits(10, 5) != 0b11111)
            return Arm64Instruction.Undefined;

        var mnemonic = CompareAndSwapMnemonics[GetAtomicSizeIndex(instruction) * AtomicOrderCount + GetCompareAndSwapOrder(instruction)];
        return CreateTransfer(mnemonic, GetRegisterOfSize(instruction, 16), GetRegisterOfSize(instruction, 0), instruction);
    }

    private static Arm64Instruction CompareAndSwapPair(uint instruction)
    {
        if (instruction.GetBits(10, 5) != 0b11111)
            return Arm64Instruction.Undefined;

        return CreateCompareAndSwapPair(CompareAndSwapPairMnemonics[GetCompareAndSwapOrder(instruction)], instruction.TestBit(30), instruction);
    }

    private static Arm64Instruction CheckedCompareAndSwap(uint instruction)
    {
        if (instruction.GetBits(12, 4) != 0)
            return Arm64Instruction.Undefined;

        return CreateTransfer(CheckedCompareAndSwapMnemonics[GetCheckedCompareAndSwapIndex(instruction)], instruction.GetX(16), instruction.GetX(0), instruction);
    }

    private static Arm64Instruction CheckedCompareAndSwapPair(uint instruction)
    {
        if (instruction.GetBits(12, 4) != 0)
            return Arm64Instruction.Undefined;

        return CreateCompareAndSwapPair(CheckedCompareAndSwapPairMnemonics[GetCheckedCompareAndSwapIndex(instruction)], true, instruction);
    }

    private static Arm64Instruction CreateCompareAndSwapPair(Arm64Mnemonic mnemonic, bool is64Bit, uint instruction)
    {
        //Both pairs start at an even register
        if (instruction.TestBit(16) || instruction.TestBit(0))
            return Arm64Instruction.Undefined;

        var compared = is64Bit ? instruction.GetX(16) : instruction.GetW(16);
        var swapped = is64Bit ? instruction.GetX(0) : instruction.GetW(0);

        return new()
        {
            Mnemonic = mnemonic,
            MnemonicCategory = Arm64MnemonicCategory.MemoryToOrFromRegister,
            Op0 = Arm64Operand.FromRegister(compared),
            Op1 = Arm64Operand.FromRegister(compared + 1),
            Op2 = Arm64Operand.FromRegister(swapped),
            Op3 = Arm64Operand.FromRegister(swapped + 1),
            Op4 = Arm64Operand.FromMemory(),
            MemBase = instruction.GetXOrSp(5),
        };
    }

    /// <summary>
    /// Returns 0 for a byte, 1 for a halfword and 2 for a register of either size.
    /// </summary>
    private static uint GetAtomicSizeIndex(uint instruction) => Math.Min(instruction.GetBits(30, 2), 2);

    private static uint GetCompareAndSwapOrder(uint instruction) => (instruction.GetBits(22, 1) << 1) | instruction.GetBits(15, 1);

    private static uint GetCheckedIndex(uint size, uint operation, uint order) => (size * 3 + operation - 0b1001) * AtomicOrderCount + order;

    private static uint GetCheckedCompareAndSwapIndex(uint instruction) => instruction.GetBits(30, 1) * AtomicOrderCount + instruction.GetBits(22, 2);
}
