using System.Globalization;
using Disarm.InternalDisassembly;

namespace Disarm.Tests;

/// <summary>
/// Tests what all instructions share: the operand slots, their text and the options of the disassembler.
/// </summary>
public class InstructionModelTests
{
    private const uint AddImmediate = 0x91000420; //add x0, x1, #1
    private const uint MoveRegister = 0xAA0103E0; //mov x0, x1, an alias of orr x0, xzr, x1
    private const uint Unallocated = 0x02000000;
    private const uint PermanentlyUndefined = 0x0000002A; //udf #0x2a

    private static readonly Disassembler.Options ThrowOnError = Disassembler.Options.Default;
    private static readonly Disassembler.Options WithoutAliases = Disassembler.Options.Default with { RemapAliases = false };

    [Fact]
    public void DefaultInstructionIsEmpty()
    {
        var instruction = default(Arm64Instruction);

        Assert.Equal(new Arm64Instruction(), instruction);
        Assert.Equal(Arm64Mnemonic.INVALID, instruction.Mnemonic);
        Assert.Equal(Arm64MnemonicCategory.Unspecified, instruction.MnemonicCategory);
        Assert.Equal(Arm64ConditionCode.NONE, instruction.MnemonicConditionCode);
        Assert.Equal(Arm64ConditionCode.NONE, instruction.FinalOpConditionCode);
        Assert.Equal(0ul, instruction.Address);
        Assert.Equal(0, instruction.OperandCount);
        Assert.Equal("invalid", instruction.ToAssemblyString());
    }

    [Fact]
    public void DefaultInstructionHasNoMemoryOperand()
    {
        var instruction = default(Arm64Instruction);

        Assert.Equal(Arm64Register.INVALID, instruction.MemBase);
        Assert.Equal(Arm64Register.INVALID, instruction.MemAddendReg);
        Assert.Equal(Arm64ArrangementSpecifier.None, instruction.MemBaseArrangement);
        Assert.Equal(Arm64ArrangementSpecifier.None, instruction.MemAddendArrangement);
        Assert.Equal(Arm64MemoryIndexMode.Offset, instruction.MemIndexMode);
        Assert.False(instruction.MemIsPreIndexed);
        Assert.Equal(0, instruction.MemOffset);
        Assert.False(instruction.MemOffsetIsMultipliedByVectorLength);
        Assert.Equal(Arm64ExtendType.NONE, instruction.MemExtendType);
        Assert.Equal(Arm64ShiftType.NONE, instruction.MemShiftType);
        Assert.Equal(0, instruction.MemExtendOrShiftAmount);
        Assert.False(instruction.MemHasExplicitExtendAmount);
    }

    [Fact]
    public void DefaultOperandIsEmpty()
    {
        var operand = default(Arm64Operand);

        Assert.Equal(Arm64OperandKind.None, operand.Kind);
        Assert.Equal(Arm64Register.INVALID, operand.Register);
        Assert.Equal(Arm64Register.INVALID, operand.IndexRegister);
        Assert.Equal(Arm64ArrangementSpecifier.None, operand.Arrangement);
        Assert.Equal(Arm64VectorElementWidth.None, operand.VectorElement.Width);
        Assert.Equal(0, operand.VectorElement.Index);
        Assert.Equal(0, operand.Immediate);
        Assert.Equal(double.NaN, operand.FloatingPointImmediate);
        Assert.Equal(Arm64ShiftType.NONE, operand.ShiftType);
        Assert.Equal(Arm64ExtendType.NONE, operand.ExtendType);
        Assert.Equal(0, operand.ShiftAmount);
        Assert.Equal(0, operand.RegisterCount);
        Assert.Equal(Arm64PredicateMode.None, operand.PredicateMode);
        Assert.Equal(Arm64NamedImmediateKind.None, operand.NamedImmediateKind);
        Assert.Null(operand.ImmediateName);
        Assert.Null(operand.TileNumber);
        Assert.Equal(Arm64SliceDirection.None, operand.SliceDirection);
        Assert.False(operand.IsWriteBack);
        Assert.Equal("", operand.ToString());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(6)]
    public void OperandCountIsTheNumberOfFilledSlots(int count)
    {
        var instruction = CreateInstructionWithOperands(count);

        Assert.Equal(count, instruction.OperandCount);
    }

    [Fact]
    public void GetOperandReturnsTheSlots()
    {
        var instruction = CreateInstructionWithOperands(Arm64Instruction.MaxOperandCount);
        var slots = new[] { instruction.Op0, instruction.Op1, instruction.Op2, instruction.Op3, instruction.Op4, instruction.Op5 };

        Assert.Equal(Arm64Instruction.MaxOperandCount, slots.Length);
        for (var i = 0; i < slots.Length; i++)
        {
            Assert.Equal(slots[i], instruction.GetOperand(i));
            Assert.Equal(i, instruction.GetOperand(i).Immediate);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => instruction.GetOperand(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => instruction.GetOperand(Arm64Instruction.MaxOperandCount));
    }

    [Fact]
    public void DecodedOperandsFillTheFirstSlots()
    {
        var instruction = Disassembler.DisassembleSingleInstruction(AddImmediate);

        Assert.Equal(3, instruction.OperandCount);
        Assert.Equal(Arm64Register.X0, instruction.GetOperand(0).Register);
        Assert.Equal(Arm64Register.X1, instruction.GetOperand(1).Register);
        Assert.Equal(Arm64OperandKind.Immediate, instruction.GetOperand(2).Kind);
        Assert.Equal(1, instruction.GetOperand(2).Immediate);
        Assert.Equal(Arm64OperandKind.None, instruction.GetOperand(3).Kind);
    }

    [Theory]
    [InlineData(0x10000041, 0x1004, 0x100C)] //adr x1, #8
    [InlineData(0x10FFFFE0, 0x1004, 0x1000)] //adr x0, #-4
    [InlineData(0x30000000, 0x1004, 0x1005)] //adr x0, #1
    [InlineData(0xD0000000, 0x1234, 0x3000)] //adrp x0, #0x2000
    [InlineData(0xF0FFFFE0, 0x3ABC, 0x2000)] //adrp x0, #-0x1000
    [InlineData(0x90000000, 0x7FF712345678, 0x7FF712345000)] //adrp x0, #0
    public void PcRelativeImmediatesResolveToAddresses(uint encoding, ulong address, ulong expected)
    {
        var instruction = DisassembleAt(address, encoding);

        Assert.Equal(expected, instruction.Op1PcRelImm);
        Assert.EndsWith($", 0x{expected:x}", instruction.ToAssemblyString());
    }

    [Fact]
    public void OtherOperandsAreNotPcRelative()
    {
        var instruction = Disassembler.DisassembleSingleInstruction(AddImmediate);

        Assert.Throws<Exception>(() => instruction.Op0PcRelImm);
        Assert.Throws<Exception>(() => instruction.Op2PcRelImm);
    }

    [Theory]
    [InlineData(0x0, "0x00000000 add x0, x1, #1")]
    [InlineData(0xABC0, "0x0000ABC0 add x0, x1, #1")]
    [InlineData(0x7FF712345678, "0x7FF712345678 add x0, x1, #1")]
    public void ToStringStartsWithTheAddress(ulong address, string expected)
    {
        var instruction = DisassembleAt(address, AddImmediate);

        Assert.Equal(expected, instruction.ToString());
        Assert.Equal("add x0, x1, #1", instruction.ToAssemblyString());
    }

    [Fact]
    public void UndefinedInstructionsThrowByDefault()
    {
        var exception = Assert.Throws<Exception>(() => Disassembler.Disassemble(ToBytes(AddImmediate, Unallocated), 0x1000).ToList());

        Assert.IsType<Arm64UndefinedInstructionException>(exception.InnerException);
        Assert.Contains("0x02000000", exception.Message);
        Assert.Contains("offset 4", exception.Message);
    }

    [Fact]
    public void ContinueOnErrorReturnsUndefinedInstructions()
    {
        var instructions = Disassembler.Disassemble(ToBytes(AddImmediate, Unallocated, AddImmediate), 0x1000, Disassembler.Options.IgnoreErrors).ToList();

        Assert.Equal(new[] { Arm64Mnemonic.ADD, Arm64Mnemonic.INVALID, Arm64Mnemonic.ADD }, instructions.Select(instruction => instruction.Mnemonic));
        Assert.Equal(new ulong[] { 0x1000, 0x1004, 0x1008 }, instructions.Select(instruction => instruction.Address));
        Assert.Equal(0, instructions[1].OperandCount);
        Assert.Equal("0x00001004 invalid", instructions[1].ToString());
    }

    [Fact]
    public void ThrowOnUnimplementedDoesNotApplyToUndefinedInstructions()
    {
        var options = new Disassembler.Options(RemapAliases: true, ContinueOnError: true, ThrowOnUnimplemented: true);

        var instruction = Assert.Single(Disassembler.Disassemble(ToBytes(Unallocated), 0x2000, options));

        Assert.Equal(Arm64Mnemonic.INVALID, instruction.Mnemonic);
        Assert.Equal(0x2000ul, instruction.Address);
    }

    [Fact]
    public unsafe void EveryOverloadContinuesOnError()
    {
        var input = ToBytes(Unallocated, AddImmediate);
        var options = Disassembler.Options.IgnoreErrors;
        var expected = Disassembler.Disassemble(input, 0x1000, options).ToList();

        Assert.Equal(expected, Disassembler.Disassemble((ReadOnlyMemory<byte>)input, 0x1000, options));
        Assert.Equal(expected, Disassembler.Disassemble(input, 0x1000, out var end, options));
        Assert.Equal(0x1008ul, end);

        var fromSpan = new List<Arm64Instruction>();
        foreach (var instruction in Disassembler.Disassemble((ReadOnlySpan<byte>)input, 0x1000, options))
            fromSpan.Add(instruction);
        Assert.Equal(expected, fromSpan);

        fixed (byte* pointer = input)
            Assert.Equal(expected, Disassembler.Disassemble(pointer, input.Length, 0x1000, options));
    }

    [Fact]
    public void PermanentlyUndefinedIsAnInstruction()
    {
        var instruction = DisassembleAt(0, PermanentlyUndefined);

        Assert.Equal(Arm64Mnemonic.UDF, instruction.Mnemonic);
        Assert.Equal(Arm64MnemonicCategory.Exception, instruction.MnemonicCategory);
        Assert.Equal(0x2A, instruction.Op0Imm);
        Assert.Equal("udf #0x2a", instruction.ToAssemblyString());
    }

    [Fact]
    public void AliasesAreOptional()
    {
        var alias = Disassembler.Disassemble(ToBytes(MoveRegister), 0, ThrowOnError).Single();
        var architectural = Disassembler.Disassemble(ToBytes(MoveRegister), 0, WithoutAliases).Single();

        Assert.Equal("mov x0, x1", alias.ToAssemblyString());
        Assert.Equal(2, alias.OperandCount);
        Assert.Equal(Arm64Mnemonic.ORR, architectural.Mnemonic);
        Assert.Equal(Arm64Register.XZR, architectural.Op1Reg);
        Assert.Equal(Arm64Register.X1, architectural.Op2Reg);
    }

    [Fact]
    public void RegisterListsAreOneOperand()
    {
        var instruction = Disassembler.DisassembleSingleInstruction(0x4C9F0024); //st4 { v4.16b, v5.16b, v6.16b, v7.16b }, [x1], #64

        Assert.Equal(2, instruction.OperandCount);
        Assert.Equal(Arm64OperandKind.RegisterList, instruction.Op0Kind);
        Assert.Equal(Arm64Register.V4, instruction.Op0Reg);
        Assert.Equal(4, instruction.Op0.RegisterCount);
        Assert.Equal(1, instruction.Op0.RegisterStride);
        Assert.Equal(Arm64ArrangementSpecifier.SixteenB, instruction.Op0Arrangement);
        Assert.Equal(Arm64OperandKind.Memory, instruction.Op1Kind);
        Assert.Equal(Arm64MemoryIndexMode.PostIndex, instruction.MemIndexMode);
        Assert.Equal(64, instruction.MemOffset);
    }

    [Fact]
    public void IndexedRegisterListsHaveAnElement()
    {
        var instruction = Disassembler.DisassembleSingleInstruction(0x4DE39041); //ld2 { v1.s, v2.s }[3], [x2], x3

        Assert.Equal(2, instruction.OperandCount);
        Assert.Equal(Arm64OperandKind.IndexedRegisterList, instruction.Op0Kind);
        Assert.Equal(Arm64Register.V1, instruction.Op0Reg);
        Assert.Equal(2, instruction.Op0.RegisterCount);
        Assert.Equal(Arm64ArrangementSpecifier.S, instruction.Op0Arrangement);
        Assert.Equal(3, instruction.Op0VectorElement.Index);
        Assert.Equal(Arm64Register.X3, instruction.MemAddendReg);
    }

    [Fact]
    public void VectorRegistersOnlyGoByTheirQNameAsAWhole()
    {
        Assert.Equal("q1", Arm64Operand.FromRegister(Arm64Register.V1).ToString());
        Assert.Equal("v1.4s", Arm64Operand.FromRegister(Arm64Register.V1, Arm64ArrangementSpecifier.FourS).ToString());
        Assert.Equal("v1.d[1]", Arm64Operand.FromElement(Arm64Register.V1, Arm64ArrangementSpecifier.D, 1).ToString());
        Assert.Equal("v1.h[7]", new Arm64Operand
        {
            Kind = Arm64OperandKind.VectorRegisterElement,
            Register = Arm64Register.V1,
            VectorElement = new(Arm64VectorElementWidth.H, 7),
        }.ToString());
    }

    [Fact]
    public void RegisterListsWrapAroundAndUseRangesForScalableRegisters()
    {
        Assert.Equal("{ v31.8b, v0.8b, v1.8b }", Arm64Operand.FromRegisterList(Arm64Register.V31, 3, Arm64ArrangementSpecifier.EightB).ToString());
        Assert.Equal("{ v31.s, v0.s }[3]", Arm64Operand.FromIndexedRegisterList(Arm64Register.V31, 2, Arm64ArrangementSpecifier.S, 3).ToString());
        Assert.Equal("{ z4.b, z5.b }", Arm64Operand.FromRegisterList(Arm64Register.Z4, 2, Arm64ArrangementSpecifier.B).ToString());
        Assert.Equal("{ z4.b - z7.b }", Arm64Operand.FromRegisterList(Arm64Register.Z4, 4, Arm64ArrangementSpecifier.B).ToString());
        Assert.Equal("{ z30.s, z31.s, z0.s }", Arm64Operand.FromRegisterList(Arm64Register.Z30, 3, Arm64ArrangementSpecifier.S).ToString());
        Assert.Equal("{ z3.b, z11.b }", Arm64Operand.FromRegisterList(Arm64Register.Z3, 2, Arm64ArrangementSpecifier.B, 8).ToString());
        Assert.Equal("{ p15.h, p0.h }", Arm64Operand.FromRegisterList(Arm64Register.P15, 2, Arm64ArrangementSpecifier.H).ToString());
    }

    [Theory]
    [InlineData(0x54000002, "b.hs 0x0")]
    [InlineData(0x54000003, "b.lo 0x0")]
    [InlineData(0x54000008, "b.hi 0x0")]
    public void CarryConditionsGoByTheirComparisonNames(uint encoding, string expected)
    {
        Assert.Equal(expected, DisassembleAt(0, encoding).ToAssemblyString());
    }

    [Theory]
    [InlineData(0, "#0")]
    [InlineData(9, "#9")]
    [InlineData(10, "#0xa")]
    [InlineData(-9, "#-9")]
    [InlineData(-10, "#-0xa")]
    [InlineData(int.MinValue, "#-0x80000000")]
    [InlineData(long.MinValue, "#0x8000000000000000")]
    public void ImmediatesDoNotDependOnTheCulture(long value, string expected)
    {
        var originalCulture = CultureInfo.CurrentCulture;
        var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
        culture.NumberFormat.NegativeSign = "minus";
        culture.NumberFormat.NumberDecimalSeparator = ",";
        try
        {
            CultureInfo.CurrentCulture = culture;
            Assert.Equal(expected, Arm64Operand.FromImmediate(value).ToString());
            Assert.Equal("#-0.5", Arm64Operand.FromFloatingPointImmediate(-0.5).ToString());
            Assert.Equal("#2.0", Arm64Operand.FromFloatingPointImmediate(2).ToString());
        }
        finally
        {
            CultureInfo.CurrentCulture = originalCulture;
        }
    }

    private static Arm64Instruction CreateInstructionWithOperands(int count) => new()
    {
        Op0 = CreateOperand(0, count),
        Op1 = CreateOperand(1, count),
        Op2 = CreateOperand(2, count),
        Op3 = CreateOperand(3, count),
        Op4 = CreateOperand(4, count),
        Op5 = CreateOperand(5, count),
    };

    private static Arm64Operand CreateOperand(int slot, int count) => slot < count ? Arm64Operand.FromImmediate(slot) : default;

    private static Arm64Instruction DisassembleAt(ulong address, uint encoding) => Disassembler.Disassemble(ToBytes(encoding), address).Single();

    private static byte[] ToBytes(params uint[] encodings) => encodings.SelectMany(BitConverter.GetBytes).ToArray();
}
