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
}