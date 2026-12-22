namespace Disarm.InternalDisassembly;

//Top byte 0x44
internal static partial class Arm64Sve2Integer
{
    //Bits 13-10 of the vector forms. The forms by element have the first 8 too.
    private static readonly Arm64Mnemonic[] LongMultiplyAddMnemonics =
    {
        Arm64Mnemonic.SMLALB, Arm64Mnemonic.SMLALT, Arm64Mnemonic.UMLALB, Arm64Mnemonic.UMLALT,
        Arm64Mnemonic.SMLSLB, Arm64Mnemonic.SMLSLT, Arm64Mnemonic.UMLSLB, Arm64Mnemonic.UMLSLT,
        Arm64Mnemonic.SQDMLALB, Arm64Mnemonic.SQDMLALT, Arm64Mnemonic.SQDMLSLB, Arm64Mnemonic.SQDMLSLT,
    };

    //Bits 20-16
    private static readonly Arm64Mnemonic[] PredicatedSaturatingAndHalvingMnemonics =
    {
        Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.SRSHL, Arm64Mnemonic.URSHL,
        Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID, Arm64Mnemonic.SRSHLR, Arm64Mnemonic.URSHLR,
        Arm64Mnemonic.SQSHL, Arm64Mnemonic.UQSHL, Arm64Mnemonic.SQRSHL, Arm64Mnemonic.UQRSHL,
        Arm64Mnemonic.SQSHLR, Arm64Mnemonic.UQSHLR, Arm64Mnemonic.SQRSHLR, Arm64Mnemonic.UQRSHLR,
        Arm64Mnemonic.SHADD, Arm64Mnemonic.UHADD, Arm64Mnemonic.SHSUB, Arm64Mnemonic.UHSUB,
        Arm64Mnemonic.SRHADD, Arm64Mnemonic.URHADD, Arm64Mnemonic.SHSUBR, Arm64Mnemonic.UHSUBR,
        Arm64Mnemonic.SQADD, Arm64Mnemonic.UQADD, Arm64Mnemonic.SQSUB, Arm64Mnemonic.UQSUB,
        Arm64Mnemonic.SUQADD, Arm64Mnemonic.USQADD, Arm64Mnemonic.SQSUBR, Arm64Mnemonic.UQSUBR,
    };

    private static Arm64Instruction DisassembleMultiplyAdd(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(10, 5);

        switch (opcode)
        {
            case 0b00000 or 0b00001 when size != 0:
                //H elements add up two products of B elements, larger ones four products
                var sourceSize = size == 1 ? 0 : size - 2;
                return CreateThreeVectors(instruction, opcode == 0 ? Arm64Mnemonic.SDOT : Arm64Mnemonic.UDOT, size, sourceSize, sourceSize);
            case 0b00010 or 0b00011 when size != 0:
                return CreateThreeVectors(instruction, opcode == 0b00010 ? Arm64Mnemonic.SQDMLALBT : Arm64Mnemonic.SQDMLSLBT, size, size - 1, size - 1);
            case >= 0b00100 and <= 0b00111 when size >= 2:
                return CreateThreeVectors(instruction, Arm64Mnemonic.CDOT, size, size - 2, size - 2) with { Op3 = GetRotation(instruction) };
            case >= 0b01000 and <= 0b01111:
                return CreateThreeVectors(instruction, opcode < 0b01100 ? Arm64Mnemonic.CMLA : Arm64Mnemonic.SQRDCMLAH, size) with { Op3 = GetRotation(instruction) };
            case >= 0b10000 and <= 0b11011 when size != 0:
                return CreateThreeVectors(instruction, LongMultiplyAddMnemonics[opcode & 0b1111], size, size - 1, size - 1);
            case 0b11100:
                return CreateThreeVectors(instruction, Arm64Mnemonic.SQRDMLAH, size);
            case 0b11101:
                return CreateThreeVectors(instruction, Arm64Mnemonic.SQRDMLSH, size);
            case 0b11110 when size == 2:
                return CreateThreeVectors(instruction, Arm64Mnemonic.USDOT, size, size - 2, size - 2);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassemblePredicatedSaturatingAndHalving(uint instruction)
    {
        var mnemonic = PredicatedSaturatingAndHalvingMnemonics[instruction.GetBits(16, 5)];
        return mnemonic == Arm64Mnemonic.INVALID
            ? Arm64Instruction.Undefined
            : CreatePredicatedDestructive(instruction, mnemonic, instruction.GetBits(22, 2));
    }

    private static Arm64Instruction DisassemblePredicatedPairwiseAndUnary(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var unaryMode = instruction.TestBit(17) ? Arm64PredicateMode.Zeroing : Arm64PredicateMode.Merging;

        return instruction.GetBits(16, 5) switch
        {
            0b00000 or 0b00010 when size == 2 => CreatePredicatedUnary(instruction, Arm64Mnemonic.URECPE, unaryMode, size, size),
            0b00001 or 0b00011 when size == 2 => CreatePredicatedUnary(instruction, Arm64Mnemonic.URSQRTE, unaryMode, size, size),
            0b00100 when size != 0 => CreatePredicatedUnary(instruction, Arm64Mnemonic.SADALP, unaryMode, size, size - 1),
            0b00101 when size != 0 => CreatePredicatedUnary(instruction, Arm64Mnemonic.UADALP, unaryMode, size, size - 1),
            0b01000 or 0b01010 => CreatePredicatedUnary(instruction, Arm64Mnemonic.SQABS, unaryMode, size, size),
            0b01001 or 0b01011 => CreatePredicatedUnary(instruction, Arm64Mnemonic.SQNEG, unaryMode, size, size),
            0b10000 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.SUBP, size),
            0b10001 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.ADDP, size),
            0b10100 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.SMAXP, size),
            0b10101 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.UMAXP, size),
            0b10110 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.SMINP, size),
            0b10111 => CreatePredicatedDestructive(instruction, Arm64Mnemonic.UMINP, size),
            _ => Arm64Instruction.Undefined,
        };
    }

    private static Arm64Instruction DisassembleClampAccumulateAndQuadwordPermute(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(10, 4);

        switch (opcode)
        {
            case 0b0000:
                return CreateThreeVectors(instruction, Arm64Mnemonic.SCLAMP, size);
            case 0b0001:
                return CreateThreeVectors(instruction, Arm64Mnemonic.UCLAMP, size);
            case 0b0010 or 0b0011:
                //The size field only tells the forms apart here, both multiply H elements into S ones
                var mnemonic = opcode == 0b0010 ? Arm64Mnemonic.SDOT : Arm64Mnemonic.UDOT;
                return size switch
                {
                    0 => CreateThreeVectors(instruction, mnemonic, 2, 1, 1),
                    2 => CreateTwoVectors(instruction, mnemonic, 2, 1) with { Op2 = GetDotProductGroup(instruction, 2, 1) },
                    _ => Arm64Instruction.Undefined,
                };
            case 0b0100 when size == 3:
                return CreateThreeVectors(instruction, Arm64Mnemonic.MLAPT, size);
            case 0b0101:
                return CreateLong(instruction, Arm64Mnemonic.SABAL);
            case 0b0110 when size == 3:
                //Overwrites the first factor, and the addend is encoded where MLAPT has a factor
                return Create(Arm64Mnemonic.MADPT) with
                {
                    Op0 = Arm64Operand.FromRegister(instruction.GetZ(0), Arm64ArrangementSpecifier.D),
                    Op1 = Arm64Operand.FromRegister(instruction.GetZ(16), Arm64ArrangementSpecifier.D),
                    Op2 = Arm64Operand.FromRegister(instruction.GetZ(5), Arm64ArrangementSpecifier.D),
                };
            case 0b0111:
                return CreateLong(instruction, Arm64Mnemonic.UABAL);
            case 0b1000:
                return CreateThreeVectors(instruction, Arm64Mnemonic.ZIPQ1, size);
            case 0b1001:
                return CreateThreeVectors(instruction, Arm64Mnemonic.ZIPQ2, size);
            case 0b1010:
                return CreateThreeVectors(instruction, Arm64Mnemonic.UZPQ1, size);
            case 0b1011:
                return CreateThreeVectors(instruction, Arm64Mnemonic.UZPQ2, size);
            case 0b1110:
                return CreateThreeVectors(instruction, Arm64Mnemonic.TBLQ, size) with
                {
                    Op1 = Arm64Operand.FromRegisterList(instruction.GetZ(5), 1, Arm64SveUtils.ToArrangement(size)),
                };
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction DisassembleMultiplyByElement(uint instruction)
    {
        var size = instruction.GetBits(22, 2);
        var opcode = instruction.GetBits(10, 6);

        switch (opcode)
        {
            case 0b000000 when size < 2:
                return CreateHalfwordDotProductByElement(instruction, Arm64Mnemonic.SDOT);
            case 0b000001 when size < 2:
                return CreateHalfwordDotProductByElement(instruction, Arm64Mnemonic.UDOT);
            case 0b000010:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.MLA);
            case 0b000011:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.MLS);
            case 0b000100:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.SQRDMLAH);
            case 0b000101:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.SQRDMLSH);
            case 0b111100:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.SQDMULH);
            case 0b111101:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.SQRDMULH);
            case 0b111110:
                return CreateMultiplyBySameSizeElement(instruction, Arm64Mnemonic.MUL);
        }

        if (size < 2)
            return Arm64Instruction.Undefined;

        switch (opcode)
        {
            case 0b000000:
                return CreateDotProductByElement(instruction, Arm64Mnemonic.SDOT);
            case 0b000001:
                return CreateDotProductByElement(instruction, Arm64Mnemonic.UDOT);
            case 0b000110 when size == 2:
                return CreateDotProductByElement(instruction, Arm64Mnemonic.USDOT);
            case 0b000111 when size == 2:
                return CreateDotProductByElement(instruction, Arm64Mnemonic.SUDOT);
            case >= 0b010000 and <= 0b010011:
                return CreateDotProductByElement(instruction, Arm64Mnemonic.CDOT) with { Op3 = GetRotation(instruction) };
            case >= 0b011000 and <= 0b011111:
                //The size field is one more than the size of the elements in these
                return CreateTwoVectors(instruction, opcode < 0b011100 ? Arm64Mnemonic.CMLA : Arm64Mnemonic.SQRDCMLAH, size - 1, size - 1) with
                {
                    Op2 = GetElement(instruction, size - 1),
                    Op3 = GetRotation(instruction),
                };
        }

        //In what is left, bit 11 belongs to the index
        var isTop = instruction.TestBit(10);
        switch (instruction.GetBits(12, 4))
        {
            case 0b0010:
                return CreateLongMultiplyByElement(instruction, isTop ? Arm64Mnemonic.SQDMLALT : Arm64Mnemonic.SQDMLALB);
            case 0b0011:
                return CreateLongMultiplyByElement(instruction, isTop ? Arm64Mnemonic.SQDMLSLT : Arm64Mnemonic.SQDMLSLB);
            case >= 0b1000 and <= 0b1011:
                return CreateLongMultiplyByElement(instruction, LongMultiplyAddMnemonics[instruction.GetBits(12, 2) << 1 | instruction.GetBits(10, 1)]);
            case 0b1100:
                return CreateLongMultiplyByElement(instruction, isTop ? Arm64Mnemonic.SMULLT : Arm64Mnemonic.SMULLB);
            case 0b1101:
                return CreateLongMultiplyByElement(instruction, isTop ? Arm64Mnemonic.UMULLT : Arm64Mnemonic.UMULLB);
            case 0b1110:
                return CreateLongMultiplyByElement(instruction, isTop ? Arm64Mnemonic.SQDMULLT : Arm64Mnemonic.SQDMULLB);
            default:
                return Arm64Instruction.Undefined;
        }
    }

    private static Arm64Instruction CreateMultiplyBySameSizeElement(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = Math.Max(instruction.GetBits(22, 2), 1);
        var index = size == 1 ? GetLongElementIndex(instruction) : GetElementIndex(instruction);

        return CreateTwoVectors(instruction, mnemonic, size, size) with
        {
            Op2 = Arm64Operand.FromElement(GetElementRegister(instruction), Arm64SveUtils.ToArrangement(size), (int)index),
        };
    }

    private static Arm64Instruction CreateHalfwordDotProductByElement(uint instruction, Arm64Mnemonic mnemonic)
    {
        var element = Arm64Operand.FromElement(GetElementRegister(instruction), Arm64ArrangementSpecifier.B, (int)GetLongElementIndex(instruction));
        return CreateTwoVectors(instruction, mnemonic, 1, 0) with { Op2 = Arm64SveUtils.ToDotProductGroup(element, Arm64ArrangementSpecifier.H) };
    }

    private static Arm64Instruction CreateDotProductByElement(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        return CreateTwoVectors(instruction, mnemonic, size, size - 2) with { Op2 = GetDotProductGroup(instruction, size, size - 2) };
    }

    private static Arm64Instruction CreateLongMultiplyByElement(uint instruction, Arm64Mnemonic mnemonic)
    {
        var size = instruction.GetBits(22, 2);
        var index = GetElementIndex(instruction) << 1 | instruction.GetBits(11, 1);

        return CreateTwoVectors(instruction, mnemonic, size, size - 1) with
        {
            Op2 = Arm64Operand.FromElement(GetElementRegister(instruction), Arm64SveUtils.ToArrangement(size - 1), (int)index),
        };
    }

    private static Arm64Operand GetElement(uint instruction, uint elementSize) =>
        Arm64Operand.FromElement(GetElementRegister(instruction), Arm64SveUtils.ToArrangement(elementSize), (int)GetElementIndex(instruction));

    private static Arm64Operand GetDotProductGroup(uint instruction, uint resultSize, uint elementSize) =>
        Arm64SveUtils.ToDotProductGroup(GetElement(instruction, elementSize), Arm64SveUtils.ToArrangement(resultSize));

    //Bits 20-16 hold the register and the index. The biggest elements need one bit less for the index, and leave it to the register.
    private static Arm64Register GetElementRegister(uint instruction) =>
        Arm64Register.Z0 + (int)instruction.GetBits(16, instruction.GetBits(22, 2) == 3 ? 4 : 3);

    private static uint GetElementIndex(uint instruction) =>
        instruction.GetBits(22, 2) == 3 ? instruction.GetBits(20, 1) : instruction.GetBits(19, 2);

    //Results of H elements take the low bit of the size field for the index
    private static uint GetLongElementIndex(uint instruction) => instruction.GetBits(22, 1) << 2 | GetElementIndex(instruction);

    private static Arm64Operand GetRotation(uint instruction) => Arm64Operand.FromImmediate(instruction.GetBits(10, 2) * 90);
}
