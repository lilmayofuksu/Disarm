using Disarm.InternalDisassembly;

namespace Disarm.Tests;

public class AppleAmxTests
{
    private const uint First = 0x00201000;
    private const uint Last = 0x002013FF;

    private static readonly Disassembler.Options WithAmx = Disassembler.Options.IgnoreErrors with { DecodeAppleAmx = true };

    [Theory]
    [InlineData(0x00201000, "amxldx x0")]
    [InlineData(0x00201021, "amxldy x1")]
    [InlineData(0x0020105E, "amxstx x30")]
    [InlineData(0x0020107F, "amxsty xzr")]
    [InlineData(0x00201089, "amxldz x9")]
    [InlineData(0x002010B1, "amxstz x17")]
    [InlineData(0x002010C8, "amxldzi x8")]
    [InlineData(0x002010FC, "amxstzi x28")]
    [InlineData(0x00201100, "amxextrx x0")]
    [InlineData(0x00201121, "amxextry x1")]
    [InlineData(0x0020115E, "amxfma64 x30")]
    [InlineData(0x0020117F, "amxfms64 xzr")]
    [InlineData(0x00201189, "amxfma32 x9")]
    [InlineData(0x002011B1, "amxfms32 x17")]
    [InlineData(0x002011C8, "amxmac16 x8")]
    [InlineData(0x002011FC, "amxfma16 x28")]
    [InlineData(0x00201200, "amxfms16 x0")]
    [InlineData(0x00201241, "amxvecint x1")]
    [InlineData(0x0020127E, "amxvecfp x30")]
    [InlineData(0x0020129F, "amxmatint xzr")]
    [InlineData(0x002012A9, "amxmatfp x9")]
    [InlineData(0x002012D1, "amxgenlut x17")]
    [InlineData(0x00201220, "amxset")]
    [InlineData(0x00201221, "amxclr")]
    public void DecodesEveryOperation(uint encoding, string assembly)
    {
        var instruction = Assert.Single(Disassembler.Disassemble(BitConverter.GetBytes(encoding), 0, WithAmx));

        Assert.Equal(assembly, instruction.ToAssemblyString().Replace('\t', ' '));
        Assert.Equal(Arm64MnemonicCategory.AppleMatrixCoprocessor, instruction.MnemonicCategory);
        Assert.Equal(0, instruction.GetWrittenRegisters().Count);
    }

    [Fact]
    public void ReadsItsRegister()
    {
        var instruction = AppleAmx.Disassemble(0x0020118B); //amxfma32 x11

        Assert.Equal(1, instruction.GetReadRegisters().Count);
        Assert.True(instruction.GetReadRegisters().Contains(Arm64Register.X11));
        Assert.Equal(Arm64OperandAccess.Read, instruction.GetOperandAccess(0));
    }

    [Fact]
    public void RejectsUnusedEncodings()
    {
        var decoded = DisassembleRange(First, Last, WithAmx).Count(instruction => instruction.Mnemonic != Arm64Mnemonic.INVALID);

        Assert.Equal(22 * 32 + 2, decoded); //22 operations with a register, and two without
    }

    [Fact]
    public void ChangesNothingAroundItsEncodings()
    {
        Assert.All(DisassembleRange(First - 0x400, First - 1, WithAmx), instruction => Assert.Equal(Arm64Mnemonic.INVALID, instruction.Mnemonic));
        Assert.All(DisassembleRange(Last + 1, Last + 0x400, WithAmx), instruction => Assert.Equal(Arm64Mnemonic.INVALID, instruction.Mnemonic));
    }

    [Fact]
    public void IsOffByDefault()
    {
        Assert.False(Disassembler.Options.Default.DecodeAppleAmx);
        Assert.All(DisassembleRange(First, Last, Disassembler.Options.IgnoreErrors), instruction => Assert.Equal(Arm64Mnemonic.INVALID, instruction.Mnemonic));
    }

    private static List<Arm64Instruction> DisassembleRange(uint first, uint last, Disassembler.Options options)
    {
        var input = Enumerable.Range((int)first, (int)(last - first + 1)).SelectMany(BitConverter.GetBytes).ToArray();
        return Disassembler.Disassemble(input, 0, options).ToList();
    }
}
