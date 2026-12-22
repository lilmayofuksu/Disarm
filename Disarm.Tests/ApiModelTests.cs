using System.Globalization;
using Disarm.InternalDisassembly;

namespace Disarm.Tests;

/// <summary>
/// Tests the entry points of the disassembler and what the public types promise about every instruction.
/// </summary>
public class ApiModelTests
{
    private const uint Nop = 0xD503201F;
    private const uint AddImmediate = 0x91000420; //add x0, x1, #1

    [Fact]
    public unsafe void NativeInputCanBeEnumeratedMoreThanOnce()
    {
        fixed (byte* input = ToBytes(Nop, AddImmediate))
        {
            var instructions = Disassembler.Disassemble(input, 8, 0x1000);

            Assert.Equal(2, instructions.Count());
            Assert.Equal(new ulong[] { 0x1000, 0x1004 }, instructions.Select(instruction => instruction.Address));

            using var first = instructions.GetEnumerator();
            using var second = instructions.GetEnumerator();
            Assert.True(first.MoveNext());
            Assert.True(first.MoveNext());
            Assert.True(second.MoveNext());
            Assert.Equal(0x1004ul, first.Current.Address);
            Assert.Equal(0x1000ul, second.Current.Address);

            first.Reset();
            Assert.True(first.MoveNext());
            Assert.Equal(0x1000ul, first.Current.Address);
        }
    }

    [Fact]
    public unsafe void InputThatEndsInsideAnInstructionThrowsAfterTheLastWholeOne()
    {
        var input = ToBytes(Nop, Nop)[..6];

        Assert.Equal(1, CountUntilPartialInstruction(Disassembler.Disassemble(input, 0)));
        Assert.Equal(1, CountUntilPartialInstruction(Disassembler.Disassemble((ReadOnlyMemory<byte>)input, 0)));
        fixed (byte* pointer = input)
            Assert.Equal(1, CountUntilPartialInstruction(Disassembler.Disassemble(pointer, input.Length, 0)));
        Assert.Throws<Exception>(() => Disassembler.Disassemble(input, 0, out _));
    }

    [Fact]
    public unsafe void EmptyInputHasNoInstructions()
    {
        Assert.Empty(Disassembler.Disassemble(Array.Empty<byte>(), 0x1000));
        Assert.Empty(Disassembler.Disassemble(ReadOnlyMemory<byte>.Empty, 0x1000));
        Assert.Empty(Disassembler.Disassemble(null, 0, 0x1000));
        Assert.Empty(Disassembler.Disassemble(ReadOnlySpan<byte>.Empty, 0x1000, out var end));
        Assert.Equal(0x1000ul, end);
    }

    [Theory]
    [InlineData(0x17FFFFFF, 0, 0xFFFFFFFFFFFFFFFC)] //b #-4
    [InlineData(0x14000001, 0xFFFFFFFFFFFFFFFC, 0)] //b #4
    public void AddressesWrapAround(uint encoding, ulong address, ulong expected)
    {
        var instruction = Assert.Single(Disassembler.Disassemble(ToBytes(encoding), address));

        Assert.Equal(address, instruction.Address);
        Assert.Equal(expected, instruction.BranchTarget);
        Assert.Equal($"b 0x{expected:x}", instruction.ToAssemblyString());
    }

    [Theory]
    [InlineData(0x14000002)] //b
    [InlineData(0x94000002)] //bl
    [InlineData(0x54000040)] //b.eq
    [InlineData(0x54000050)] //bc.eq
    [InlineData(0xB4000041)] //cbz x1
    [InlineData(0x35000041)] //cbnz w1
    [InlineData(0x36180041)] //tbz w1, #3
    [InlineData(0xB7180041)] //tbnz x1, #0x23
    [InlineData(0xF4020041)] //cbgt x1, x2
    [InlineData(0xF5218041)] //cblt x1, #3
    [InlineData(0x74428041)] //cbbhi w1, w2
    [InlineData(0x74E2C041)] //cbhne w1, w2
    public void EveryDirectBranchHasATarget(uint encoding)
    {
        var instruction = Assert.Single(Disassembler.Disassemble(ToBytes(encoding), 0x1000));

        Assert.Equal(0x1008ul, instruction.BranchTarget);
    }

    [Theory]
    [InlineData(0x5E040420, Arm64VectorElementWidth.S, 0, "mov s0, v1.s[0]")]
    [InlineData(0x9EAE0020, Arm64VectorElementWidth.D, 1, "fmov x0, v1.d[1]")]
    [InlineData(0x64A12002, Arm64VectorElementWidth.S, 0, "fmul z2.s, z0.s, z1.s[0]")]
    [InlineData(0x05702000, Arm64VectorElementWidth.Q, 1, "mov z0.q, z0.q[1]")]
    [InlineData(0x0F80E005, Arm64VectorElementWidth.S, 0, "sdot v5.2s, v0.8b, v0.4b[0]")]
    [InlineData(0xC08C4012, Arm64VectorElementWidth.None, 0, "luti2 { z18.b, z19.b }, zt0, z0[0]")]
    public void ElementsHaveAWidth(uint encoding, Arm64VectorElementWidth width, int index, string text)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);
        var operand = instruction.GetOperand(instruction.OperandCount - 1);

        Assert.Equal(Arm64OperandKind.VectorRegisterElement, operand.Kind);
        Assert.Equal(width, operand.VectorElement.Width);
        Assert.Equal(index, operand.VectorElement.Index);
        Assert.Equal(text, instruction.ToAssemblyString());
    }

    [Fact]
    public void ElementsOfListsHaveAWidth()
    {
        var list = Disassembler.DisassembleSingleInstruction(0x4D408008).Op0; //ld1 { v8.s }[2], [x0]

        Assert.Equal(Arm64VectorElementWidth.S, list.VectorElement.Width);
        Assert.Equal(2, list.VectorElement.Index);
        Assert.Equal("{ v8.s }[2]", list.ToString());
    }

    [Fact]
    public void WholeRegistersHaveNoElement()
    {
        var operand = Disassembler.DisassembleSingleInstruction(0x64A12002).Op0; //fmul z2.s, z0.s, z1.s[0]

        Assert.Equal(Arm64ArrangementSpecifier.S, operand.Arrangement);
        Assert.Equal(Arm64VectorElementWidth.None, operand.VectorElement.Width);
    }

    [Theory]
    [InlineData(typeof(Arm64Mnemonic))]
    [InlineData(typeof(Arm64Register))]
    [InlineData(typeof(Arm64ShiftType))]
    [InlineData(typeof(Arm64ExtendType))]
    public void PrintedEnumsHaveNoGaps(Type type)
    {
        var values = Enum.GetValues(type).Cast<object>().Select(value => Convert.ToInt32(value, CultureInfo.InvariantCulture));

        Assert.Equal(Enumerable.Range(0, Enum.GetNames(type).Length), values);
    }

    [Fact]
    public void DecodingDoesNotAllocate()
    {
        var input = ToBytes(Nop, AddImmediate, 0x02000000, 0x64A12002, 0x4D408008);
        DecodeAll(input);

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 100; i++)
            DecodeAll(input);

        Assert.Equal(before, GC.GetAllocatedBytesForCurrentThread());
    }

    private static void DecodeAll(byte[] input)
    {
        foreach (var _ in Disassembler.Disassemble((ReadOnlySpan<byte>)input, 0, Disassembler.Options.IgnoreErrors))
        {
        }
    }

    private static int CountUntilPartialInstruction(IEnumerable<Arm64Instruction> instructions)
    {
        var count = 0;
        using var enumerator = instructions.GetEnumerator();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            while (enumerator.MoveNext())
                count++;
        });
        return count;
    }

    private static byte[] ToBytes(params uint[] encodings) => encodings.SelectMany(BitConverter.GetBytes).ToArray();
}
