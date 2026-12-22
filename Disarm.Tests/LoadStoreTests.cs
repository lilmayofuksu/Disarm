using Disarm.InternalDisassembly;
using Xunit.Abstractions;

namespace Disarm.Tests;

public class LoadStoreTests : BaseDisarmTest
{
    public LoadStoreTests(ITestOutputHelper testOutputHelper) : base(testOutputHelper) { }

    [Fact]
    public void LoadStoreRegisterFromImm()
    {
        DisassembleAndCheckMnemonic(0x38420F59U, Arm64Mnemonic.LDRB);
        
        var instruction = DisassembleAndCheckMnemonic(0xFD41C100U, Arm64Mnemonic.LDR);
        
        Assert.Equal("0x00000000 ldr d0, [x8, #0x380]", instruction.ToString());
    }

    [Fact]
    public void LoadStoreRegFromRegOffset()
    {
        var instruction = DisassembleAndCheckMnemonic(0xB8697949U, Arm64Mnemonic.LDR);
        
        Assert.Equal(Arm64Register.W9, instruction.Op0Reg);
        Assert.Equal(Arm64OperandKind.Memory, instruction.Op1Kind);
        Assert.Equal(Arm64Register.X10, instruction.MemBase);
        Assert.Equal(Arm64Register.X9, instruction.MemAddendReg);
        Assert.Equal(Arm64ShiftType.LSL, instruction.MemShiftType);
        Assert.Equal(2, instruction.MemExtendOrShiftAmount);
        
        Assert.Equal("0x00000000 ldr w9, [x10, x9, lsl #2]", instruction.ToString());
    }

    [Fact]
    public void LoadRegFromMemImmPostIndex()
    {
        var instruction = DisassembleAndCheckMnemonic(0xF8420688, Arm64Mnemonic.LDR);
        
        Assert.Equal(Arm64Register.X8, instruction.Op0Reg);
        Assert.Equal(Arm64OperandKind.Memory, instruction.Op1Kind);
        Assert.Equal(Arm64Register.X20, instruction.MemBase);
        Assert.Equal(0x20, instruction.MemOffset);
        Assert.Equal(Arm64MemoryIndexMode.PostIndex, instruction.MemIndexMode);
        
        Assert.Equal("0x00000000 ldr x8, [x20], #0x20", instruction.ToString());
    }

    [Fact]
    public void TestLoadStoreMemoryTags()
    {
        var insn = DisassembleAndCheckMnemonic(0xD920341F, Arm64Mnemonic.STG);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.Memory, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.SP, insn.Op0Reg);
        Assert.Equal(Arm64Register.X0, insn.MemBase);
        Assert.Equal(0x30, insn.MemOffset);
        
        Assert.Equal(Arm64MemoryIndexMode.PostIndex, insn.MemIndexMode);
        
        Assert.Equal("0x00000000 stg sp, [x0], #0x30", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD920001F, Arm64Mnemonic.STZGM);
        Assert.Equal("0x00000000 stzgm xzr, [x0]", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD960341F, Arm64Mnemonic.STZG);
        Assert.Equal("0x00000000 stzg sp, [x0], #0x30", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD960001F, Arm64Mnemonic.LDG);
        Assert.Equal("0x00000000 ldg xzr, [x0]", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD9A0001F, Arm64Mnemonic.STGM);
        Assert.Equal("0x00000000 stgm xzr, [x0]", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD9A0341F, Arm64Mnemonic.ST2G);
        Assert.Equal("0x00000000 st2g sp, [x0], #0x30", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD9E0341F, Arm64Mnemonic.STZ2G);
        Assert.Equal("0x00000000 stz2g sp, [x0], #0x30", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0xD9E0001F, Arm64Mnemonic.LDGM);
        Assert.Equal("0x00000000 ldgm xzr, [x0]", insn.ToString());
    }

    [Fact]
    public void TestLoadRegisterLiteral()
    {
        var insn = DisassembleAndCheckMnemonic(0x18000101, Arm64Mnemonic.LDR); //LDR, 32-bit variant
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.W1, insn.Op0Reg);
        Assert.Equal(0x20u, insn.Op1PcRelImm);
        
        Assert.Equal("0x00000000 ldr w1, 0x20", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0x58000101, Arm64Mnemonic.LDR); //LDR, 64-bit variant
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        
        Assert.Equal(Arm64Register.X1, insn.Op0Reg);
        
        Assert.Equal("0x00000000 ldr x1, 0x20", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0x98000101, Arm64Mnemonic.LDRSW);
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.X1, insn.Op0Reg);
        Assert.Equal(0x20u, insn.Op1PcRelImm);
        
        Assert.Equal("0x00000000 ldrsw x1, 0x20", insn.ToString());
        
        //TODO Better tests for PRFM when we support the prefetch operand type
        DisassembleAndCheckMnemonic(0xD8000101, Arm64Mnemonic.PRFM);

        insn = DisassembleAndCheckMnemonic(0x1C000101, Arm64Mnemonic.LDR); //LDR, 32-bit SIMD variant
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.S1, insn.Op0Reg);
        Assert.Equal(0x20u, insn.Op1PcRelImm);
        
        Assert.Equal("0x00000000 ldr s1, 0x20", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0x5C000101, Arm64Mnemonic.LDR); //LDR, 64-bit SIMD variant
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.D1, insn.Op0Reg);
        Assert.Equal(0x20u, insn.Op1PcRelImm);
        
        Assert.Equal("0x00000000 ldr d1, 0x20", insn.ToString());
        
        insn = DisassembleAndCheckMnemonic(0x9C000101, Arm64Mnemonic.LDR); //LDR, 128-bit SIMD variant
        
        Assert.Equal(Arm64OperandKind.Register, insn.Op0Kind);
        Assert.Equal(Arm64OperandKind.ImmediatePcRelative, insn.Op1Kind);
        
        Assert.Equal(Arm64Register.V1, insn.Op0Reg);
        Assert.Equal(0x20u, insn.Op1PcRelImm);
        
        Assert.Equal("0x00000000 ldr q1, 0x20", insn.ToString());
    }

    [Fact]
    public void TestLoadStoredOrdered()
    {
        var insn = DisassembleAndCheckMnemonic(0xC8DFFE88,  Arm64Mnemonic.LDAR);
        Assert.Equal("0x00000000 ldar x8, [x20]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x08DFFC41, Arm64Mnemonic.LDARB);
        Assert.Equal("0x00000000 ldarb w1, [x2]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x089FFC83, Arm64Mnemonic.STLRB);
        Assert.Equal("0x00000000 stlrb w3, [x4]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x48DFFCC5, Arm64Mnemonic.LDARH);
        Assert.Equal("0x00000000 ldarh w5, [x6]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x489FFD07, Arm64Mnemonic.STLRH);
        Assert.Equal("0x00000000 stlrh w7, [x8]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x88DFFD49, Arm64Mnemonic.LDAR);
        Assert.Equal("0x00000000 ldar w9, [x10]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x889FFD8B, Arm64Mnemonic.STLR);
        Assert.Equal("0x00000000 stlr w11, [x12]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xC89FFE0F, Arm64Mnemonic.STLR);
        Assert.Equal("0x00000000 stlr x15, [x16]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xC8DF7E51, Arm64Mnemonic.LDLAR);
        Assert.Equal("0x00000000 ldlar x17, [x18]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x889F7E93, Arm64Mnemonic.STLLR);
        Assert.Equal("0x00000000 stllr w19, [x20]", insn.ToString());
    }

    [Fact]
    public void TestLoadRegExtended()
    {
        var insn = DisassembleAndCheckMnemonic(0xF8685928, Arm64Mnemonic.LDR);

        Assert.Equal("0x00000000 ldr x8, [x9, w8, uxtw #3]", insn.ToString());
    }

    [Fact]
    public void TestVector128RegOffset()
    {
        //STR Q1, [X2, X3, LSL #4]
        var insn = DisassembleAndCheckMnemonic(0x3CA37841, Arm64Mnemonic.STR);

        Assert.Equal(Arm64Register.V1, insn.Op0Reg);
        Assert.Equal(Arm64Register.X2, insn.MemBase);
        Assert.Equal(Arm64Register.X3, insn.MemAddendReg);
        Assert.Equal(Arm64ShiftType.LSL, insn.MemShiftType);
        Assert.Equal(4, insn.MemExtendOrShiftAmount);

        Assert.Equal("0x00000000 str q1, [x2, x3, lsl #4]", insn.ToString());

        //LDR Q30, [X5, W6, UXTW #4]
        insn = DisassembleAndCheckMnemonic(0x3CE658BE, Arm64Mnemonic.LDR);

        Assert.Equal(Arm64Register.V30, insn.Op0Reg);
        Assert.Equal(Arm64ExtendType.UXTW, insn.MemExtendType);
        Assert.Equal(4, insn.MemExtendOrShiftAmount);

        Assert.Equal("0x00000000 ldr q30, [x5, w6, uxtw #4]", insn.ToString());
    }

    [Fact]
    public void TestVectorRegOffset()
    {
        var insn = DisassembleAndCheckMnemonic(0x3C256883, Arm64Mnemonic.STR);
        Assert.Equal("0x00000000 str b3, [x4, x5]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x7C25D883, Arm64Mnemonic.STR);
        Assert.Equal("0x00000000 str h3, [x4, w5, sxtw #1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xBC627829, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr s9, [x1, x2, lsl #2]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xFC645867, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr d7, [x3, w4, uxtw #3]", insn.ToString());
    }

    [Fact]
    public void TestGpRegOffset()
    {
        var insn = DisassembleAndCheckMnemonic(0xF82CD96A, Arm64Mnemonic.STR);
        Assert.Equal("0x00000000 str x10, [x11, w12, sxtw #3]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB863C841, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr w1, [x2, w3, sxtw]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x38296907, Arm64Mnemonic.STRB);
        Assert.Equal("0x00000000 strb w7, [x8, x9]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x38294907, Arm64Mnemonic.STRB);
        Assert.Equal("0x00000000 strb w7, [x8, w9, uxtw]", insn.ToString());

        //LSL #0 with the S flag set is encoded distinctly from a plain register offset
        insn = DisassembleAndCheckMnemonic(0x38697907, Arm64Mnemonic.LDRB);
        Assert.Equal("0x00000000 ldrb w7, [x8, x9, lsl #0]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x782778C5, Arm64Mnemonic.STRH);
        Assert.Equal("0x00000000 strh w5, [x6, x7, lsl #1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x7867D8C5, Arm64Mnemonic.LDRH);
        Assert.Equal("0x00000000 ldrh w5, [x6, w7, sxtw #1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xF876FAB4, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr x20, [x21, x22, sxtx #3]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xF876EAB4, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr x20, [x21, x22, sxtx]", insn.ToString());
    }

    [Fact]
    public void TestSignedLoadRegOffset()
    {
        var insn = DisassembleAndCheckMnemonic(0x38A36841, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb x1, [x2, x3]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x38E34841, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb w1, [x2, w3, uxtw]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x78AB7949, Arm64Mnemonic.LDRSH);
        Assert.Equal("0x00000000 ldrsh x9, [x10, x11, lsl #1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x78EBD949, Arm64Mnemonic.LDRSH);
        Assert.Equal("0x00000000 ldrsh w9, [x10, w11, sxtw #1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB8A57883, Arm64Mnemonic.LDRSW);
        Assert.Equal("0x00000000 ldrsw x3, [x4, x5, lsl #2]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB8A55883, Arm64Mnemonic.LDRSW);
        Assert.Equal("0x00000000 ldrsw x3, [x4, w5, uxtw #2]", insn.ToString());
    }

    [Fact]
    public void TestSignedLoadFromImm()
    {
        var insn = DisassembleAndCheckMnemonic(0x39801441, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb x1, [x2, #5]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x39C01441, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb w1, [x2, #5]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x79800C83, Arm64Mnemonic.LDRSH);
        Assert.Equal("0x00000000 ldrsh x3, [x4, #6]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x79C00C83, Arm64Mnemonic.LDRSH);
        Assert.Equal("0x00000000 ldrsh w3, [x4, #6]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB9804107, Arm64Mnemonic.LDRSW);
        Assert.Equal("0x00000000 ldrsw x7, [x8, #0x40]", insn.ToString());

        //LDRSB X5, [X6], #-16 (post-index)
        insn = DisassembleAndCheckMnemonic(0x389F04C5, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb x5, [x6], #-0x10", insn.ToString());

        //LDRSB W5, [X6, #-16]! (pre-index)
        insn = DisassembleAndCheckMnemonic(0x38DF0CC5, Arm64Mnemonic.LDRSB);
        Assert.Equal("0x00000000 ldrsb w5, [x6, #-0x10]!", insn.ToString());
    }

    [Fact]
    public void TestUnscaledLoadsStores()
    {
        var insn = DisassembleAndCheckMnemonic(0x3C1FD041, Arm64Mnemonic.STUR);
        Assert.Equal("0x00000000 stur b1, [x2, #-3]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x7C4070A4, Arm64Mnemonic.LDUR);
        Assert.Equal("0x00000000 ldur h4, [x5, #7]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xBC1F70E6, Arm64Mnemonic.STUR);
        Assert.Equal("0x00000000 stur s6, [x7, #-9]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xFC40B128, Arm64Mnemonic.LDUR);
        Assert.Equal("0x00000000 ldur d8, [x9, #0xb]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x3C9F316A, Arm64Mnemonic.STUR);
        Assert.Equal("0x00000000 stur q10, [x11, #-0xd]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x3CC0F1AC, Arm64Mnemonic.LDUR);
        Assert.Equal("0x00000000 ldur q12, [x13, #0xf]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB81EF1EE, Arm64Mnemonic.STUR);
        Assert.Equal("0x00000000 stur w14, [x15, #-0x11]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xF8413230, Arm64Mnemonic.LDUR);
        Assert.Equal("0x00000000 ldur x16, [x17, #0x13]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x381EB272, Arm64Mnemonic.STURB);
        Assert.Equal("0x00000000 sturb w18, [x19, #-0x15]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x784172B4, Arm64Mnemonic.LDURH);
        Assert.Equal("0x00000000 ldurh w20, [x21, #0x17]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x389E72F6, Arm64Mnemonic.LDURSB);
        Assert.Equal("0x00000000 ldursb x22, [x23, #-0x19]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x38DE72F6, Arm64Mnemonic.LDURSB);
        Assert.Equal("0x00000000 ldursb w22, [x23, #-0x19]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x7881B338, Arm64Mnemonic.LDURSH);
        Assert.Equal("0x00000000 ldursh x24, [x25, #0x1b]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x78C1B338, Arm64Mnemonic.LDURSH);
        Assert.Equal("0x00000000 ldursh w24, [x25, #0x1b]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xB89E337A, Arm64Mnemonic.LDURSW);
        Assert.Equal("0x00000000 ldursw x26, [x27, #-0x1d]", insn.ToString());
    }

    [Fact]
    public void TestLoadStorePairs()
    {
        var insn = DisassembleAndCheckMnemonic(0x29010861, Arm64Mnemonic.STP);
        Assert.Equal("0x00000000 stp w1, w2, [x3, #8]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xA97F14C4, Arm64Mnemonic.LDP);
        Assert.Equal("0x00000000 ldp x4, x5, [x6, #-0x10]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x2D01A127, Arm64Mnemonic.STP);
        Assert.Equal("0x00000000 stp s7, s8, [x9, #0xc]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x6D7EAD8A, Arm64Mnemonic.LDP);
        Assert.Equal("0x00000000 ldp d10, d11, [x12, #-0x18]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xAD0139ED, Arm64Mnemonic.STP);
        Assert.Equal("0x00000000 stp q13, q14, [x15, #0x20]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x697FC650, Arm64Mnemonic.LDPSW);
        Assert.Equal("0x00000000 ldpsw x16, x17, [x18, #-4]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xA9C152B3, Arm64Mnemonic.LDP);
        Assert.Equal("0x00000000 ldp x19, x20, [x21, #0x10]!", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xA8BE5F16, Arm64Mnemonic.STP);
        Assert.Equal("0x00000000 stp x22, x23, [x24], #-0x20", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x69008861, Arm64Mnemonic.STGP);
        Assert.Equal("0x00000000 stgp x1, x2, [x3, #0x10]", insn.ToString());
    }

    [Fact]
    public void TestLoadStoreNoAllocatePairs()
    {
        var insn = DisassembleAndCheckMnemonic(0x28010861, Arm64Mnemonic.STNP);
        Assert.Equal("0x00000000 stnp w1, w2, [x3, #8]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xA87F14C4, Arm64Mnemonic.LDNP);
        Assert.Equal("0x00000000 ldnp x4, x5, [x6, #-0x10]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x2C01A127, Arm64Mnemonic.STNP);
        Assert.Equal("0x00000000 stnp s7, s8, [x9, #0xc]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x6C7EAD8A, Arm64Mnemonic.LDNP);
        Assert.Equal("0x00000000 ldnp d10, d11, [x12, #-0x18]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xAC4139ED, Arm64Mnemonic.LDNP);
        Assert.Equal("0x00000000 ldnp q13, q14, [x15, #0x20]", insn.ToString());
    }

    [Fact]
    public void TestLoadStoreExclusive()
    {
        var insn = DisassembleAndCheckMnemonic(0xC85F7C20, Arm64Mnemonic.LDXR);
        Assert.Equal("0x00000000 ldxr x0, [x1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x085F7C62, Arm64Mnemonic.LDXRB);
        Assert.Equal("0x00000000 ldxrb w2, [x3]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x485F7CA4, Arm64Mnemonic.LDXRH);
        Assert.Equal("0x00000000 ldxrh w4, [x5]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x885FFCE6, Arm64Mnemonic.LDAXR);
        Assert.Equal("0x00000000 ldaxr w6, [x7]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xC8087D49, Arm64Mnemonic.STXR);
        Assert.Equal("0x00000000 stxr w8, x9, [x10]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x080B7DAC, Arm64Mnemonic.STXRB);
        Assert.Equal("0x00000000 stxrb w11, w12, [x13]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x880EFE0F, Arm64Mnemonic.STLXR);
        Assert.Equal("0x00000000 stlxr w14, w15, [x16]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4811FE72, Arm64Mnemonic.STLXRH);
        Assert.Equal("0x00000000 stlxrh w17, w18, [x19]", insn.ToString());
    }

    [Fact]
    public void TestLoadStoreMultipleStructures()
    {
        var insn = DisassembleAndCheckMnemonic(0x4CDF7000, Arm64Mnemonic.LD1);
        Assert.Equal("0x00000000 ld1 { v0.16b }, [x0], #0x10", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x0C407041, Arm64Mnemonic.LD1);
        Assert.Equal("0x00000000 ld1 { v1.8b }, [x2]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4C86A8A3, Arm64Mnemonic.ST1);
        Assert.Equal("0x00000000 st1 { v3.4s, v4.4s }, [x5], x6", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4C408527, Arm64Mnemonic.LD2);
        Assert.Equal("0x00000000 ld2 { v7.8h, v8.8h }, [x9]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x0CDF4881, Arm64Mnemonic.LD3);
        Assert.Equal("0x00000000 ld3 { v1.2s, v2.2s, v3.2s }, [x4], #0x18", insn.ToString());

        //register lists wrap around v31
        insn = DisassembleAndCheckMnemonic(0x4C00803F, Arm64Mnemonic.ST2);
        Assert.Equal("0x00000000 st2 { v31.16b, v0.16b }, [x1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x0C407CC5, Arm64Mnemonic.LD1);
        Assert.Equal("0x00000000 ld1 { v5.1d }, [x6]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4C400800, Arm64Mnemonic.LD4);
        Assert.Equal("0x00000000 ld4 { v0.4s, v1.4s, v2.4s, v3.4s }, [x0]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4C9F0024, Arm64Mnemonic.ST4);
        Assert.Equal("0x00000000 st4 { v4.16b, v5.16b, v6.16b, v7.16b }, [x1], #0x40", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4CC30448, Arm64Mnemonic.LD4);
        Assert.Equal("0x00000000 ld4 { v8.8h, v9.8h, v10.8h, v11.8h }, [x2], x3", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x4C402C8C, Arm64Mnemonic.LD1);
        Assert.Equal("0x00000000 ld1 { v12.2d, v13.2d, v14.2d, v15.2d }, [x4]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x0C9F20BE, Arm64Mnemonic.ST1);
        Assert.Equal("0x00000000 st1 { v30.8b, v31.8b, v0.8b, v1.8b }, [x5], #0x20", insn.ToString());
    }

    [Fact]
    public void TestVector128FromImmUnsigned()
    {
        //the imm12 for q registers scales by 16
        var insn = DisassembleAndCheckMnemonic(0x3D800BE0, Arm64Mnemonic.STR);
        Assert.Equal("0x00000000 str q0, [sp, #0x20]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x3DC05441, Arm64Mnemonic.LDR);
        Assert.Equal("0x00000000 ldr q1, [x2, #0x150]", insn.ToString());
    }

    [Fact]
    public void TestRegOffsetUndefinedOption()
    {
        //option<1> == 0 is unallocated for register offset loads/stores
        DisassembleAndCheckMnemonic(0xB8638841, Arm64Mnemonic.INVALID);
    }

    [Fact]
    public void TestLoadAcquireRcPc()
    {
        //compilers set every bit of Rs, which is ignored
        var insn = DisassembleAndCheckMnemonic(0xB8BFC020, Arm64Mnemonic.LDAPR);
        Assert.Equal("0x00000000 ldapr w0, [x1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0xF8BFC020, Arm64Mnemonic.LDAPR);
        Assert.Equal("0x00000000 ldapr x0, [x1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x38BFC020, Arm64Mnemonic.LDAPRB);
        Assert.Equal("0x00000000 ldaprb w0, [x1]", insn.ToString());

        insn = DisassembleAndCheckMnemonic(0x78BFC020, Arm64Mnemonic.LDAPRH);
        Assert.Equal("0x00000000 ldaprh w0, [x1]", insn.ToString());
    }
}
