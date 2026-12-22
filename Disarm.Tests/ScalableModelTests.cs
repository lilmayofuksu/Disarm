using Disarm.InternalDisassembly;

namespace Disarm.Tests;

/// <summary>
/// Tests the fields of SVE and SME instructions that their text doesn't show, or shows the same way for different values.
/// </summary>
public class ScalableModelTests
{
    [Theory]
    [InlineData(0x44B80008, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 3)] //sdot z8.s, z0.b, z0.b[3]
    [InlineData(0x44E10213, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.D, 0)] //sdot z19.d, z16.h, z1.h[0]
    [InlineData(0x4490C8F3, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //sdot z19.s, z7.h, z0.h[2]
    [InlineData(0x44AC05C2, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 1)] //udot z2.s, z14.b, z4.b[1]
    [InlineData(0x44B71A24, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 2)] //usdot z4.s, z17.b, z7.b[2]
    [InlineData(0x44B41C17, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 2)] //sudot z23.s, z0.b, z4.b[2]
    [InlineData(0x44A54048, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 0)] //cdot z8.s, z2.b, z5.b[0], #0
    [InlineData(0x44F0478D, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.D, 1)] //cdot z13.d, z28.h, z0.h[1], #90
    [InlineData(0x64394210, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 3)] //fdot z16.s, z16.h, z1.h[3]
    [InlineData(0x642A4792, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.H, 2)] //fdot z18.h, z28.b, z2.b[2]
    [InlineData(0x64624608, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 0)] //fdot z8.s, z16.b, z2.b[0]
    [InlineData(0x6471403A, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //bfdot z26.s, z1.h, z1.h[2]
    [InlineData(0xC1549622, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 1)] //sdot za.s[w8, 2, vgx4], { z16.b - z19.b }, z4.b[1]
    [InlineData(0xC1D7C40F, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.D, 1)] //sdot za.d[w10, 7, vgx4], { z0.h - z3.h }, z7.h[1]
    [InlineData(0xC1513E13, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 3)] //udot za.s[w9, 3, vgx2], { z16.h, z17.h }, z1.h[3]
    [InlineData(0xC15F9CAC, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 3)] //usdot za.s[w8, 4, vgx4], { z4.b - z7.b }, z15.b[3]
    [InlineData(0xC158FABD, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 2)] //sudot za.s[w11, 5, vgx4], { z20.b - z23.b }, z8.b[2]
    [InlineData(0xC1521CCE, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 3)] //fdot za.s[w8, 6, vgx2], { z6.h, z7.h }, z2.h[3]
    [InlineData(0xC1507ADE, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //bfdot za.s[w11, 6, vgx2], { z22.h, z23.h }, z0.h[2]
    [InlineData(0xC15F288A, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //fvdot za.s[w9, 2, vgx2], { z4.h, z5.h }, z15.h[2]
    [InlineData(0xC15008DC, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //bfvdot za.s[w8, 4, vgx2], { z6.h, z7.h }, z0.h[2]
    [InlineData(0xC1DDAC8A, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.D, 1)] //svdot za.d[w9, 2, vgx4], { z4.h - z7.h }, z13.h[1]
    [InlineData(0xC15F6877, Arm64ArrangementSpecifier.H, Arm64VectorElementWidth.S, 2)] //uvdot za.s[w11, 7, vgx2], { z2.h, z3.h }, z15.h[2]
    [InlineData(0xC15ECFAA, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 3)] //usvdot za.s[w10, 2, vgx4], { z28.b - z31.b }, z14.b[3]
    [InlineData(0xC158E6B8, Arm64ArrangementSpecifier.B, Arm64VectorElementWidth.S, 1)] //suvdot za.s[w11, 0, vgx4], { z20.b - z23.b }, z8.b[1]
    public void DotProductsSelectAGroupAsWideAsTheResult(uint encoding, Arm64ArrangementSpecifier arrangement, Arm64VectorElementWidth width, int index)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);
        var group = instruction.Op2;

        Assert.Equal(Arm64OperandKind.VectorRegisterElement, group.Kind);
        Assert.Equal(arrangement, group.Arrangement);
        Assert.Equal(instruction.Op1Arrangement, group.Arrangement);
        Assert.Equal(width, group.VectorElement.Width);
        Assert.Equal(index, group.VectorElement.Index);
        Assert.EndsWith($".{arrangement.ToDisassemblyString()}[{index}]", group.ToString());
    }

    [Theory]
    [InlineData(0x44B16201, Arm64VectorElementWidth.H, 2)] //cmla z1.h, z16.h, z1.h[2], #0
    [InlineData(0x44FE6E4B, Arm64VectorElementWidth.S, 1)] //cmla z11.s, z18.s, z14.s[1], #270
    [InlineData(0x44F374FE, Arm64VectorElementWidth.S, 1)] //sqrdcmlah z30.s, z7.s, z3.s[1], #90
    [InlineData(0x64F115FA, Arm64VectorElementWidth.S, 1)] //fcmla z26.s, z15.s, z1.s[1], #90
    public void ComplexPairsHaveTheWidthOfOnePart(uint encoding, Arm64VectorElementWidth width, int index)
    {
        var pair = Disassembler.DisassembleSingleInstruction(encoding).Op2;

        Assert.Equal(width, pair.VectorElement.Width);
        Assert.Equal(index, pair.VectorElement.Index);
    }

    [Theory]
    [InlineData(0x64EA4AE9, Arm64VectorElementWidth.H, 3)] //bfmlalb z9.s, z23.h, z2.h[3]
    [InlineData(0x44FBE777, Arm64VectorElementWidth.S, 2)] //sqdmullt z23.d, z27.s, z11.s[2]
    [InlineData(0xC1816403, Arm64VectorElementWidth.H, 1)] //smlall za.d[w11, 12:15], z0.h, z1.h[1]
    [InlineData(0xC1058AB7, Arm64VectorElementWidth.B, 10)] //sumlall za.s[w8, 12:15], z21.b, z5.b[10]
    [InlineData(0xC19FDF16, Arm64VectorElementWidth.H, 7)] //bfmlal za.s[w10, 4:5, vgx4], { z24.h - z27.h }, z15.h[7]
    public void WideningMultipliesSelectASingleElement(uint encoding, Arm64VectorElementWidth width, int index)
    {
        var element = Disassembler.DisassembleSingleInstruction(encoding).Op2;

        Assert.Equal(width, element.VectorElement.Width);
        Assert.Equal(index, element.VectorElement.Index);
    }

    [Theory]
    [InlineData(0xE1006025)] //ldr za[w15, 5], [x1, #5, mul vl]
    [InlineData(0xE1206025)] //str za[w15, 5], [x1, #5, mul vl]
    public void LoadsAndStoresOfTheArrayHaveOneSlice(uint encoding)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);
        var slice = instruction.Op0;

        Assert.Equal(Arm64OperandKind.Slice, slice.Kind);
        Assert.Equal(Arm64Register.ZA, slice.Register);
        Assert.Null(slice.TileNumber);
        Assert.Equal(Arm64Register.W15, slice.IndexRegister);
        Assert.Equal(5, slice.Immediate);
        Assert.Equal(1, slice.SliceCount);
        Assert.Equal(5, instruction.MemOffset);
        Assert.True(instruction.MemOffsetIsMultipliedByVectorLength);
    }

    [Fact]
    public void OffsetsOfRegisterListsCountVectors()
    {
        var structure = Disassembler.DisassembleSingleInstruction(0xA421E001); //ld2b { z1.b, z2.b }, p0/z, [x0, #2, mul vl]
        var block = Disassembler.DisassembleSingleInstruction(0xA4012001); //ld1rqb { z1.b }, p0/z, [x0, #16]

        Assert.Equal(2, structure.MemOffset);
        Assert.True(structure.MemOffsetIsMultipliedByVectorLength);
        Assert.Equal(16, block.MemOffset);
        Assert.False(block.MemOffsetIsMultipliedByVectorLength);
    }

    [Theory]
    [InlineData(0xA5E0E07E, Arm64Register.Z30, 4, 1)] //ld4d { z30.d, z31.d, z0.d, z1.d }, p0/z, [x3]
    [InlineData(0xA1404820, Arm64Register.Z0, 2, 8)] //ld1w { z0.s, z8.s }, pn10/z, [x1]
    [InlineData(0x25A074DF, Arm64Register.P15, 2, 1)] //pext { p15.s, p0.s }, pn14[0]
    public void RegisterListsKeepTheirFirstRegisterAndStride(uint encoding, Arm64Register first, int count, int stride)
    {
        var registers = Disassembler.DisassembleSingleInstruction(encoding).Op0;

        Assert.Equal(Arm64OperandKind.RegisterList, registers.Kind);
        Assert.Equal(first, registers.Register);
        Assert.Equal(count, registers.RegisterCount);
        Assert.Equal(stride, registers.RegisterStride);
    }

    [Theory]
    [InlineData(0x25026352)] //mov p2.b, p8/m, p10.b
    [InlineData(0x0520D900)] //mov z0.b, p6/m, z8.b
    public void MovesFromSelectMerge(uint encoding)
    {
        var alias = Disassembler.DisassembleSingleInstruction(encoding);
        var select = Disassembler.DisassembleSingleInstruction(encoding, false);

        Assert.Equal(Arm64Mnemonic.SEL, select.Mnemonic);
        Assert.Equal(Arm64PredicateMode.None, select.Op1.PredicateMode);
        Assert.Equal(select.Op0, select.Op3);
        Assert.Equal(Arm64Mnemonic.MOV, alias.Mnemonic);
        Assert.Equal(3, alias.OperandCount);
        Assert.Equal(select.Op0, alias.Op0);
        Assert.Equal(select.Op1Reg, alias.Op1Reg);
        Assert.Equal(Arm64PredicateMode.Merging, alias.Op1.PredicateMode);
        Assert.Equal(select.Op2, alias.Op2);
    }
}
