using Disarm.InternalDisassembly;
using Xunit.Abstractions;

namespace Disarm.Tests;

public class BranchTests : BaseDisarmTest
{
    public BranchTests(ITestOutputHelper outputHelper) : base(outputHelper)
    {
    }

    [Fact]
    public void BranchAddressesAreCorrect()
    {
        ulong address = 0x023b6a90;
        var bytes = new byte[] { 0x3f, 0x69, 0xa2, 0x17 };
        var insn = Disassembler.Disassemble(bytes, address).Single();
        
        Assert.Equal(Arm64Mnemonic.B, insn.Mnemonic);
        Assert.Equal(0xc50f8cU, insn.BranchTarget);
    }

    [Fact]
    public void TestRetFamily()
    {
        var insn = DisassembleAndCheckMnemonic(0xD65F03A0, Arm64Mnemonic.RET);

        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64Register.X29, insn.Op0Reg);
        
        Assert.Equal("0x00000000 ret x29", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD65F0BFF, Arm64Mnemonic.RETAA);
        Assert.Equal("0x00000000 retaa", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD65F0FFF, Arm64Mnemonic.RETAB);
        Assert.Equal("0x00000000 retab", insn.ToString());
    }

    [Fact]
    public void TestBrFamily()
    {
        var insn = DisassembleAndCheckMnemonic(0xD61F0000, Arm64Mnemonic.BR);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64Register.X0, insn.Op0Reg);
        
        Assert.Equal("0x00000000 br x0", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD71F0801, Arm64Mnemonic.BRAA);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.Register, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.X0, insn.Op0Reg);
        Assert.Equal(Arm64Register.X1, insn.Op1Reg);
        
        Assert.Equal("0x00000000 braa x0, x1", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD71F0C01, Arm64Mnemonic.BRAB);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.Register, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.X0, insn.Op0Reg);
        Assert.Equal(Arm64Register.X1, insn.Op1Reg);
        
        Assert.Equal("0x00000000 brab x0, x1", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD61F081F, Arm64Mnemonic.BRAAZ);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64Register.X0, insn.Op0Reg);
        
        Assert.Equal("0x00000000 braaz x0", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD61F0C1F, Arm64Mnemonic.BRABZ);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        
        Assert.Equal(Arm64Register.X0, insn.Op0Reg);
        
        Assert.Equal("0x00000000 brabz x0", insn.ToString());
    }

    [Fact]
    public void TestTestAndBranch()
    {
        var insn = DisassembleAndCheckMnemonic(0x36180201, Arm64Mnemonic.TBZ);

        Assert.Equal(Arm64Register.W1, insn.Op0Reg);
        Assert.Equal(3, insn.Op1Imm);
        Assert.Equal("0x00000000 tbz w1, #3, 0x40", insn.ToString());

        //b5 set contributes bit 5 of the bit number and makes the register an x reg
        insn = DisassembleAndCheckMnemonic(0xB71FFF02, Arm64Mnemonic.TBNZ);

        Assert.Equal(Arm64Register.X2, insn.Op0Reg);
        Assert.Equal(35, insn.Op1Imm);
        Assert.Equal(-32, insn.Op2Imm);
    }
    [Theory]
    [InlineData(0xF4020041, "cbgt x1, x2, 0x8", Arm64ConditionCode.GT, Arm64Register.X1)]
    [InlineData(0x7462005F, "cbhs wzr, w2, 0x8", Arm64ConditionCode.CS, Arm64Register.WZR)]
    [InlineData(0x74228041, "cbbge w1, w2, 0x8", Arm64ConditionCode.GE, Arm64Register.W1)]
    [InlineData(0x74C2C041, "cbheq w1, w2, 0x8", Arm64ConditionCode.EQ, Arm64Register.W1)]
    [InlineData(0xF5218041, "cblt x1, #3, 0x8", Arm64ConditionCode.LT, Arm64Register.X1)]
    [InlineData(0x757F8041, "cblo w1, #0x3f, 0x8", Arm64ConditionCode.CC, Arm64Register.W1)]
    public void CompareAndBranchHasItsCondition(uint encoding, string text, Arm64ConditionCode condition, Arm64Register register)
    {
        var insn = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.Equal(text, insn.ToAssemblyString());
        Assert.Equal(condition, insn.MnemonicConditionCode);
        Assert.Equal(Arm64MnemonicCategory.ConditionalBranch, insn.MnemonicCategory);
        Assert.Equal(register, insn.Op0Reg);
        Assert.Equal(8, insn.Op2Imm);
        Assert.False(insn.GetReadRegisters().Contains(Arm64Register.NZCV));
    }

    [Theory]
    [InlineData(0x74024041)] //the size between a word and a byte
    [InlineData(0xF4028041)] //bytes of an X register
    [InlineData(0x74820041)] //a condition that isn't allocated
    [InlineData(0x7501C041)] //the bit below the immediate
    public void UnallocatedCompareAndBranchIsUndefined(uint encoding) =>
        Assert.Equal(Arm64Mnemonic.INVALID, Disassembler.DisassembleSingleInstruction(encoding).Mnemonic);

    [Fact]
    public void ReturnsAndAuthenticationsHaveTheAddressOfTheSigningInstruction()
    {
        var insn = Disassembler.Disassemble(new byte[] { 0x5F, 0x00, 0x00, 0x55 }, 0x1000).Single();

        Assert.Equal(Arm64Mnemonic.RETAASPPC, insn.Mnemonic);
        Assert.Equal(Arm64MnemonicCategory.Return, insn.MnemonicCategory);
        Assert.Equal(-8, insn.Op0Imm);
        Assert.Equal(0xFF8ul, insn.Op0PcRelImm);

        insn = Disassembler.Disassemble(new byte[] { 0x5F, 0x00, 0xA0, 0xF3 }, 0x1000).Single();

        Assert.Equal(Arm64Mnemonic.AUTIBSPPC, insn.Mnemonic);
        Assert.Equal(0xFF8ul, insn.Op0PcRelImm);
    }
}
