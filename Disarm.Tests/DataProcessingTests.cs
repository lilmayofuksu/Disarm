using Disarm.InternalDisassembly;
using Xunit.Abstractions;

namespace Disarm.Tests;

public class DataProcessingTests : BaseDisarmTest
{
    public DataProcessingTests(ITestOutputHelper testOutputHelper) : base(testOutputHelper) { }
    
    [Fact]
    public void DisassemblingBitfieldsWorks()
    {
        var insn = DisassembleAndCheckMnemonic(0x93407E95, Arm64Mnemonic.SXTW);
        Assert.Equal(Arm64Register.X21, insn.Op0Reg);
        Assert.Equal(Arm64Register.W20, insn.Op1Reg);
    }
    
    [Fact]
    public void DataProcessing1Source()
    {
        //Mostly just mnemonic checks but with some register checks sprinkled in
        DisassembleAndCheckMnemonic(0x5AC00914, Arm64Mnemonic.REV);
        DisassembleAndCheckMnemonic(0xDAC00D14, Arm64Mnemonic.REV); //but 64-bit
        DisassembleAndCheckMnemonic(0xDAC00914, Arm64Mnemonic.REV32);
        DisassembleAndCheckMnemonic(0xDAC00514, Arm64Mnemonic.REV16);

        Assert.Equal(Arm64Register.X8, DisassembleAndCheckMnemonic(0xDAC01114, Arm64Mnemonic.CLZ).Op1Reg);
        DisassembleAndCheckMnemonic(0xDAC01514, Arm64Mnemonic.CLS);
        
        Assert.Equal(Arm64Register.W20, DisassembleAndCheckMnemonic(0x5AC00114, Arm64Mnemonic.RBIT).Op0Reg);
    }

    [Fact]
    public void DataProcessing2Source() 
        => DisassembleAndCheckMnemonic(0x1AC80D2AU, Arm64Mnemonic.SDIV);

    [Fact]
    public void ConditionalCompareImmediate()
    {
        var insn = DisassembleAndCheckMnemonic(0x7A49B102U, Arm64Mnemonic.CCMP);
        
        Assert.Equal(Arm64Register.W8, insn.Op0Reg);
        Assert.Equal(Arm64Register.W9, insn.Op1Reg);
        Assert.Equal(2, insn.Op2Imm);
        Assert.Equal(Arm64ConditionCode.LT, insn.FinalOpConditionCode);
    }

    [Fact]
    public void AddSubWithCarry()
    {
        //These are all one code path except for the mnemonic. So we validate the registers on one and then check only the mnemonic on the others.
        var ins = DisassembleAndCheckMnemonic(0x9A020020, Arm64Mnemonic.ADC);
        
        Assert.Equal(Arm64Register.X0, ins.Op0Reg);
        Assert.Equal(Arm64Register.X1, ins.Op1Reg);
        Assert.Equal(Arm64Register.X2, ins.Op2Reg);
        
        DisassembleAndCheckMnemonic(0xBA020020, Arm64Mnemonic.ADCS);
        DisassembleAndCheckMnemonic(0xDA020020, Arm64Mnemonic.SBC);
        DisassembleAndCheckMnemonic(0xFA020020, Arm64Mnemonic.SBCS);
        
        //And 32-bit
        DisassembleAndCheckMnemonic(0x1A020020, Arm64Mnemonic.ADC);
        DisassembleAndCheckMnemonic(0x3A020020, Arm64Mnemonic.ADCS);
        DisassembleAndCheckMnemonic(0x5A020020, Arm64Mnemonic.SBC);
        DisassembleAndCheckMnemonic(0x7A020020, Arm64Mnemonic.SBCS);
    }

    [Fact]
    public void DataProcessing3Source()
    {
        var insn = DisassembleAndCheckMnemonic(0x9BC27C20, Arm64Mnemonic.UMULH);
        Assert.Equal("0x00000000 umulh x0, x1, x2", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9B457C83, Arm64Mnemonic.SMULH);
        Assert.Equal("0x00000000 smulh x3, x4, x5", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9B2824E6, Arm64Mnemonic.SMADDL);
        Assert.Equal("0x00000000 smaddl x6, w7, w8, x9", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9BACB56A, Arm64Mnemonic.UMSUBL);
        Assert.Equal("0x00000000 umsubl x10, w11, w12, x13", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x1B1045EE, Arm64Mnemonic.MADD);
        Assert.Equal("0x00000000 madd w14, w15, w16, w17", insn.ToString());
    }

    [Fact]
    public void DataProcessingImmediateScaleIsRight()
    {
        var insn = DisassembleAndCheckMnemonic(0x927D0108, Arm64Mnemonic.AND);

        Assert.Equal("0x00000000 and x8, x8, #8", insn.ToString());
    }

    [Fact]
    public void LogicalImmediates()
    {
        var insn = DisassembleAndCheckMnemonic(0x92407C20, Arm64Mnemonic.AND);
        Assert.Equal("0x00000000 and x0, x1, #0xffffffff", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB200CC62, Arm64Mnemonic.ORR);
        Assert.Equal("0x00000000 orr x2, x3, #0xf0f0f0f0f0f0f0f", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x520100A4, Arm64Mnemonic.EOR);
        Assert.Equal("0x00000000 eor w4, w5, #0x80000000", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xF24004E6, Arm64Mnemonic.ANDS);
        Assert.Equal("0x00000000 ands x6, x7, #3", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x927FF949, Arm64Mnemonic.AND);
        Assert.Equal("0x00000000 and x9, x10, #-2", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x3200018B, Arm64Mnemonic.ORR);
        Assert.Equal("0x00000000 orr w11, w12, #1", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9240F9CD, Arm64Mnemonic.AND);
        Assert.Equal("0x00000000 and x13, x14, #0x7fffffffffffffff", insn.ToString());
    }

    [Fact]
    public void BitfieldAliases()
    {
        var insn = DisassembleAndCheckMnemonic(0xD37CEC20, Arm64Mnemonic.LSL);
        Assert.Equal("0x00000000 lsl x0, x1, #4", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x53144C62, Arm64Mnemonic.LSL);
        Assert.Equal("0x00000000 lsl w2, w3, #0xc", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xD351FCA4, Arm64Mnemonic.LSR);
        Assert.Equal("0x00000000 lsr x4, x5, #0x11", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x53037CE6, Arm64Mnemonic.LSR);
        Assert.Equal("0x00000000 lsr w6, w7, #3", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xD37B1528, Arm64Mnemonic.UBFIZ);
        Assert.Equal("0x00000000 ubfiz x8, x9, #5, #6", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x5307396A, Arm64Mnemonic.UBFX);
        Assert.Equal("0x00000000 ubfx w10, w11, #7, #8", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x53001DAC, Arm64Mnemonic.UXTB);
        Assert.Equal("0x00000000 uxtb w12, w13", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x53003DEE, Arm64Mnemonic.UXTH);
        Assert.Equal("0x00000000 uxth w14, w15", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9349FE30, Arm64Mnemonic.ASR);
        Assert.Equal("0x00000000 asr x16, x17, #9", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x13027E72, Arm64Mnemonic.ASR);
        Assert.Equal("0x00000000 asr w18, w19, #2", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x937D0EB4, Arm64Mnemonic.SBFIZ);
        Assert.Equal("0x00000000 sbfiz x20, x21, #3, #4", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x934022F6, Arm64Mnemonic.SBFX);
        Assert.Equal("0x00000000 sbfx x22, x23, #0, #9", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x93401F38, Arm64Mnemonic.SXTB);
        Assert.Equal("0x00000000 sxtb x24, w25", insn.ToString());

        //32-bit with imms 31 is asr, not sxtw (sxtw only exists for x destinations)
        insn = DisassembleAndCheckMnemonic(0x13007C20, Arm64Mnemonic.ASR);
        Assert.Equal("0x00000000 asr w0, w1, #0", insn.ToString());
    }

    [Fact]
    public void LogicalShiftedRegisterPreservesShiftType()
    {
        var insn = DisassembleAndCheckMnemonic(0x8A823020, Arm64Mnemonic.AND);
        Assert.Equal(Arm64ShiftType.ASR, insn.Op2ShiftType);
        Assert.Equal(12, insn.Op2ShiftAmount);
        Assert.Equal("0x00000000 and x0, x1, x2, asr #12", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x0AA87D08, Arm64Mnemonic.BIC);
        Assert.Equal("0x00000000 bic w8, w8, w8, asr #31", insn.ToString());

        //a shifted zr source is not a plain mov
        insn = DisassembleAndCheckMnemonic(0xAA060FE5, Arm64Mnemonic.ORR);
        Assert.Equal("0x00000000 orr x5, xzr, x6, lsl #3", insn.ToString());
    }

    [Fact]
    public void MoveWideAliases()
    {
        var insn = DisassembleAndCheckMnemonic(0xD28000A1, Arm64Mnemonic.MOV);
        Assert.Equal("0x00000000 mov x1, #5", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xD2A000A1, Arm64Mnemonic.MOV);
        Assert.Equal("0x00000000 mov x1, #0x50000", insn.ToString());

        //movn resolves to the inverted value
        insn = DisassembleAndCheckMnemonic(0x928003F8, Arm64Mnemonic.MOV);
        Assert.Equal(Arm64Register.X24, insn.Op0Reg);
        Assert.Equal(-32, insn.Op1Imm);

        insn = DisassembleAndCheckMnemonic(0x12800000, Arm64Mnemonic.MOV);
        Assert.Equal(0xFFFFFFFFL, insn.Op1Imm);
        Assert.Equal("0x00000000 mov w0, #-1", insn.ToString());

        //movk keeps its identity, and the immediate has its shift applied
        insn = DisassembleAndCheckMnemonic(0xF2C24683, Arm64Mnemonic.MOVK);
        Assert.Equal(0x123400000000L, insn.Op1Imm);
        Assert.Equal(0x1234, insn.Op1.UnshiftedImmediate);
        Assert.Equal(32, insn.Op1ShiftAmount);
    }

    [Fact]
    public void LogicalImmediateMovAlias()
    {
        //a bitmask immediate no movz/movn could encode displays as mov
        var insn = DisassembleAndCheckMnemonic(0xB2009FE2, Arm64Mnemonic.MOV);
        Assert.Equal("0x00000000 mov x2, #0xff00ff00ff00ff", insn.ToString());

        //but a movz-able immediate keeps the orr form
        insn = DisassembleAndCheckMnemonic(0x320003E0, Arm64Mnemonic.ORR);
        Assert.Equal("0x00000000 orr w0, wzr, #1", insn.ToString());
    }

    [Fact]
    public void VariableShiftAliases()
    {
        var insn = DisassembleAndCheckMnemonic(0x9AC22020, Arm64Mnemonic.LSL);
        Assert.Equal("0x00000000 lsl x0, x1, x2", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x1AC52483, Arm64Mnemonic.LSR);
        Assert.Equal("0x00000000 lsr w3, w4, w5", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9AC828E6, Arm64Mnemonic.ASR);
        Assert.Equal("0x00000000 asr x6, x7, x8", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x1ACB2D49, Arm64Mnemonic.ROR);
        Assert.Equal("0x00000000 ror w9, w10, w11", insn.ToString());
    }

    [Fact]
    public void CnegAlias()
    {
        var insn = DisassembleAndCheckMnemonic(0x5A811420, Arm64Mnemonic.CNEG);
        Assert.Equal("0x00000000 cneg w0, w1, eq", insn.ToString());
    }

    [Fact]
    public void MultiplyAliases()
    {
        var insn = DisassembleAndCheckMnemonic(0x9B287CE6, Arm64Mnemonic.SMULL);
        Assert.Equal("0x00000000 smull x6, w7, w8", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9BAB7D49, Arm64Mnemonic.UMULL);
        Assert.Equal("0x00000000 umull x9, w10, w11", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9B2EFDAC, Arm64Mnemonic.SMNEGL);
        Assert.Equal("0x00000000 smnegl x12, w13, w14", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x9BB1FE0F, Arm64Mnemonic.UMNEGL);
        Assert.Equal("0x00000000 umnegl x15, w16, w17", insn.ToString());
    }

    [Fact]
    public void BitfieldInsertAliases()
    {
        var insn = DisassembleAndCheckMnemonic(0xB3783C41, Arm64Mnemonic.BFI);
        Assert.Equal("0x00000000 bfi x1, x2, #8, #0x10", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x33043C83, Arm64Mnemonic.BFXIL);
        Assert.Equal("0x00000000 bfxil w3, w4, #4, #0xc", insn.ToString());

        //inserting from zr clears the bits
        insn = DisassembleAndCheckMnemonic(0xB3701FE5, Arm64Mnemonic.BFC);
        Assert.Equal("0x00000000 bfc x5, #0x10, #8", insn.ToString());
    }

    [Fact]
    public void AdrIsPcRelative()
    {
        var insn = Disassembler.Disassemble(new byte[] { 0x8A, 0x00, 0x00, 0x10 }, 0x1C73FA0).Single();

        Assert.Equal(Arm64Mnemonic.ADR, insn.Mnemonic);
        Assert.Equal(Arm64Register.X10, insn.Op0Reg);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        Assert.Equal(0x10, insn.Op1Imm);
        Assert.Equal(0x1C73FB0UL, insn.Op1PcRelImm);
        Assert.Equal("0x01C73FA0 adr x10, 0x1c73fb0", insn.ToString());

        insn = Disassembler.Disassemble(new byte[] { 0xA0, 0xFE, 0xFF, 0x10 }, 0x1C67FA4).Single();

        Assert.Equal(Arm64Mnemonic.ADR, insn.Mnemonic);
        Assert.Equal(-0x2C, insn.Op1Imm);
        Assert.Equal(0x1C67F78UL, insn.Op1PcRelImm);
        Assert.Equal("0x01C67FA4 adr x0, 0x1c67f78", insn.ToString());
    }

    [Fact]
    public void TestCompareTagSubtractAlias()
    {
        var insn = DisassembleAndCheckMnemonic(0xBAC2003F, Arm64Mnemonic.CMPP);

        Assert.Equal(Arm64MnemonicCategory.Comparison, insn.MnemonicCategory);
        Assert.Equal("0x00000000 cmpp x1, x2", insn.ToString());
    }
}
