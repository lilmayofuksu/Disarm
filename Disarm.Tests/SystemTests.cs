using Disarm.InternalDisassembly;
using Xunit.Abstractions;

namespace Disarm.Tests;

public class SystemTests : BaseDisarmTest
{
    public SystemTests(ITestOutputHelper testOutputHelper) : base(testOutputHelper) { }

    [Fact]
    public void TestMnemonics()
    {
        DisassembleAndCheckMnemonic(0xD5031000, Arm64Mnemonic.WFET);
        DisassembleAndCheckMnemonic(0xD5031020, Arm64Mnemonic.WFIT);
        DisassembleAndCheckMnemonic(0xD5080000, Arm64Mnemonic.SYS);
        DisassembleAndCheckMnemonic(0xD5280000, Arm64Mnemonic.SYSL);
        DisassembleAndCheckMnemonic(0xD5300000, Arm64Mnemonic.MRS);
        DisassembleAndCheckMnemonic(0xD5100000, Arm64Mnemonic.MSR);
    }

    [Fact]
    public void TestSystemRegisterMoves()
    {
        var mrs = DisassembleAndCheckMnemonic(0xD53BD055, Arm64Mnemonic.MRS);
        Assert.Equal(Arm64Register.X21, mrs.Op0Reg);
        Assert.Equal(Arm64OperandKind.NamedImmediate, mrs.Op1Kind);
        Assert.Equal("TPIDR_EL0", mrs.Op1.ImmediateName);
        Assert.Equal(0xDE82L, mrs.Op1Imm);
        Assert.Equal("0x00000000 mrs x21, TPIDR_EL0", mrs.ToString());

        var msr = DisassembleAndCheckMnemonic(0xD51BD055, Arm64Mnemonic.MSR);
        Assert.Equal(Arm64OperandKind.NamedImmediate, msr.Op0Kind);
        Assert.Equal(0xDE82L, msr.Op0Imm);
        Assert.Equal(Arm64Register.X21, msr.Op1Reg);
        Assert.Equal("0x00000000 msr TPIDR_EL0, x21", msr.ToString());

        var nzcv = DisassembleAndCheckMnemonic(0xD53B4203, Arm64Mnemonic.MRS);
        Assert.Equal("0x00000000 mrs x3, NZCV", nzcv.ToString());

        var cntvct = DisassembleAndCheckMnemonic(0xD53BE044, Arm64Mnemonic.MRS);
        Assert.Equal("0x00000000 mrs x4, CNTVCT_EL0", cntvct.ToString());

        //system registers without a name are written as their encoding
        var unmapped = DisassembleAndCheckMnemonic(0xD5300000, Arm64Mnemonic.MRS);
        Assert.Equal(0x8000L, unmapped.Op1Imm);
        Assert.Equal("0x00000000 mrs x0, S2_0_C0_C0_0", unmapped.ToString());
    }

    [Fact]
    public void TestUndefined()
    {
        DisassembleAndCheckMnemonic(0x00000000, Arm64Mnemonic.UDF);

        var insn = DisassembleAndCheckMnemonic(0x0000FFFF, Arm64Mnemonic.UDF);
        Assert.Equal(0xFFFF, insn.Op0Imm);
        Assert.Equal("0x00000000 udf #0xffff", insn.ToString());
    }
    [Theory]
    [InlineData(0xD50C811F, Arm64Mnemonic.TLBI, "alle2os", Arm64Register.INVALID)]
    [InlineData(0xD50C8116, Arm64Mnemonic.TLBI, "alle2os", Arm64Register.X22)]
    [InlineData(0xD508873F, Arm64Mnemonic.TLBI, "vae1", Arm64Register.XZR)]
    [InlineData(0xD508A330, Arm64Mnemonic.PLBI, "perme1is", Arm64Register.X16)]
    [InlineData(0xD508C13B, Arm64Mnemonic.GIC, "cden", Arm64Register.X27)]
    [InlineData(0xD508C1FF, Arm64Mnemonic.GIC, "cdeoi", Arm64Register.INVALID)]
    [InlineData(0xD508C03F, Arm64Mnemonic.GSB, "ack", Arm64Register.INVALID)]
    public void SystemOperationsHaveANameAndMaybeARegister(uint encoding, Arm64Mnemonic mnemonic, string name, Arm64Register register)
    {
        var insn = DisassembleAndCheckMnemonic(encoding, mnemonic);

        Assert.Equal(name, insn.Op0.ImmediateName);
        Assert.Equal(register, insn.Op1Reg);
    }

    [Theory]
    [InlineData(0xD5088702)] //tlbi vmalle1
    [InlineData(0xD5087502)] //ic iallu
    [InlineData(0xD508C1E2)] //gic cdeoi
    [InlineData(0xD508C002)] //gsb sys
    public void OperationsWithoutARegisterStayGenericWhenTheyHaveOne(uint encoding)
    {
        var insn = DisassembleAndCheckMnemonic(encoding, Arm64Mnemonic.SYS);

        Assert.Equal(Arm64Register.X2, insn.Op4Reg);
    }

    [Fact]
    public void TestTIndexChanges()
    {
        var insn = DisassembleAndCheckMnemonic(0xD5964084, Arm64Mnemonic.TCHANGEB);
        Assert.Equal(Arm64Register.X4, insn.Op0Reg);
        Assert.Equal(4, insn.Op1Imm);
        Assert.Equal("nb", insn.Op2.ImmediateName);
        Assert.Equal("0x00000000 tchangeb x4, #4, nb", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xD5800041, Arm64Mnemonic.TCHANGEF);
        Assert.Equal(2, insn.OperandCount);
        Assert.Equal("0x00000000 tchangef x1, x2", insn.ToString());
    }
}
