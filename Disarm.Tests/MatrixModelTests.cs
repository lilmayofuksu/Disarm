using Disarm.InternalDisassembly;

namespace Disarm.Tests;

/// <summary>
/// Tests the fields of the newer SME instructions that their text doesn't show, or shows the same way for different values.
/// </summary>
public class MatrixModelTests
{
    [Theory]
    [InlineData(0xC1D4192F, Arm64VectorElementWidth.H, 5)] //fvdot za.h[w8, 7, vgx2], { z8.b, z9.b }, z4.b[5]
    [InlineData(0xC11EF643, Arm64VectorElementWidth.H, 2)] //fdot za.h[w11, 3, vgx4], { z16.b - z19.b }, z14.b[2]
    [InlineData(0xC15F6EFF, Arm64VectorElementWidth.S, 3)] //fdot za.s[w11, 7, vgx2], { z22.b, z23.b }, z15.b[3]
    [InlineData(0xC1D90A88, Arm64VectorElementWidth.S, 1)] //fvdotb za.s[w8, 0, vgx4], { z20.b, z21.b }, z9.b[1]
    [InlineData(0xC1D26A54, Arm64VectorElementWidth.S, 0)] //fvdott za.s[w11, 4, vgx4], { z18.b, z19.b }, z2.b[0]
    [InlineData(0xC1CB0949, Arm64VectorElementWidth.B, 5)] //fmlal za.h[w8, 2:3], z10.b, z11.b[5]
    [InlineData(0xC14BFF43, Arm64VectorElementWidth.B, 15)] //fmlall za.s[w11, 12:15], z26.b, z11.b[15]
    public void EightBitFloatsAreSelectedInGroupsOnlyByDotProducts(uint encoding, Arm64VectorElementWidth width, int index)
    {
        var element = Disassembler.DisassembleSingleInstruction(encoding).Op2;

        Assert.Equal(Arm64OperandKind.VectorRegisterElement, element.Kind);
        Assert.Equal(Arm64ArrangementSpecifier.B, element.Arrangement);
        Assert.Equal(width, element.VectorElement.Width);
        Assert.Equal(index, element.VectorElement.Index);
    }

    [Theory]
    [InlineData(0xC1D90A88, 2, 4, 1)] //fvdotb za.s[w8, 0, vgx4], { z20.b, z21.b }, z9.b[1]
    [InlineData(0xC1D4192F, 2, 2, 1)] //fvdot za.h[w8, 7, vgx2], { z8.b, z9.b }, z4.b[5]
    [InlineData(0xC1B14221, 4, 4, 4)] //fmlall za.s[w10, 4:7, vgx4], { z16.b - z19.b }, { z16.b - z19.b }
    [InlineData(0xC13A2BE7, 4, 4, 2)] //fmlal za.h[w9, 6:7, vgx4], { z31.b, z0.b, z1.b, z2.b }, z10.b
    public void VectorGroupsCanBeLargerThanTheList(uint encoding, int registerCount, int vectorGroupSize, int sliceCount)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.Equal(vectorGroupSize, instruction.Op0.VectorGroupSize);
        Assert.Equal(sliceCount, instruction.Op0.SliceCount);
        Assert.Equal(registerCount, instruction.Op1.RegisterCount);
    }

    [Theory]
    [InlineData(0xC04F33F0, 3, "zt0[3, mul vl]")] //movt zt0[3, mul vl], z16
    [InlineData(0xC04F03FB, 0, "zt0")] //movt zt0, z27
    public void PartsOfTheLookupTableAreAsLongAsAVector(uint encoding, int index, string text)
    {
        var part = Disassembler.DisassembleSingleInstruction(encoding).Op0;

        Assert.Equal(Arm64OperandKind.VectorRegisterElement, part.Kind);
        Assert.Equal(Arm64Register.ZT0, part.Register);
        Assert.Equal(Arm64VectorElementWidth.Vector, part.VectorElement.Width);
        Assert.Equal(index, part.VectorElement.Index);
        Assert.Equal(text, part.ToString());
    }

    [Theory]
    [InlineData(0xC09A0213, Arm64Register.Z19, 4, Arm64Register.Z4, 3)] //luti6 { z19.b, z23.b, z27.b, z31.b }, zt0, { z4 - z6 }
    [InlineData(0xC08B00C4, Arm64Register.Z4, 1, Arm64Register.Z6, 2)] //luti4 { z4.b - z7.b }, zt0, { z6, z7 }
    public void LookupsTakeIndicesFromSeveralVectors(uint encoding, Arm64Register first, int stride, Arm64Register firstIndices, int indicesCount)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.Equal(first, instruction.Op0Reg);
        Assert.Equal(4, instruction.Op0.RegisterCount);
        Assert.Equal(stride, instruction.Op0.RegisterStride);
        Assert.Equal(Arm64Register.ZT0, instruction.Op1Reg);
        Assert.Equal(Arm64OperandKind.RegisterList, instruction.Op2Kind);
        Assert.Equal(firstIndices, instruction.Op2Reg);
        Assert.Equal(indicesCount, instruction.Op2.RegisterCount);
        Assert.Equal(Arm64ArrangementSpecifier.None, instruction.Op2Arrangement);
    }

    [Theory]
    [InlineData(0x80740849, 1, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.B, Arm64Register.Z22, 0)] //ftmopa za1.h, { z2.b, z3.b }, z20.b, z22[0]
    [InlineData(0x817F1FE9, 1, Arm64ArrangementSpecifier.H, Arm64ArrangementSpecifier.H, Arm64Register.Z31, 2)] //bftmopa za1.h, { z30.h, z31.h }, z31.h, z31[2]
    [InlineData(0x80498493, 3, Arm64ArrangementSpecifier.S, Arm64ArrangementSpecifier.B, Arm64Register.Z21, 1)] //stmopa za3.s, { z4.b, z5.b }, z9.b, z21[1]
    public void SparseOuterProductsEndWithAPartOfAVector(uint encoding, int tile, Arm64ArrangementSpecifier tileArrangement, Arm64ArrangementSpecifier sourceArrangement, Arm64Register last, int index)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.Equal(Arm64OperandKind.Tile, instruction.Op0Kind);
        Assert.Equal(tile, instruction.Op0.TileNumber);
        Assert.Equal(tileArrangement, instruction.Op0Arrangement);
        Assert.Equal(sourceArrangement, instruction.Op1Arrangement);
        Assert.Equal(sourceArrangement, instruction.Op2Arrangement);
        Assert.Equal(last, instruction.Op3Reg);
        Assert.Equal(index, instruction.Op3.VectorElement.Index);
        Assert.Equal(Arm64MnemonicCategory.ScalableMatrixExtension, instruction.MnemonicCategory);
    }
}
