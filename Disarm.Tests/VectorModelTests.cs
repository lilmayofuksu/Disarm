using Disarm.InternalDisassembly;

namespace Disarm.Tests;

/// <summary>
/// Tests the fields of Advanced SIMD and floating-point instructions that their text doesn't show, or shows the same way for different values.
/// </summary>
public class VectorModelTests
{
    [Theory]
    [InlineData(0x9EAE0041, 1)] //fmov x1, v2.d[1]
    [InlineData(0x9EAF0041, 0)] //fmov v1.d[1], x2
    [InlineData(0x4E183C41, 1)] //mov x1, v2.d[1]
    [InlineData(0x4E181C41, 0)] //mov v1.d[1], x2
    public void MovesOfTheTopHalfNameTheSameElement(uint encoding, int elementSlot)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);
        var element = instruction.GetOperand(elementSlot);
        var general = instruction.GetOperand(1 - elementSlot);

        Assert.Equal(Arm64OperandKind.VectorRegisterElement, element.Kind);
        Assert.Equal(elementSlot == 0 ? Arm64Register.V1 : Arm64Register.V2, element.Register);
        Assert.Equal(Arm64ArrangementSpecifier.None, element.Arrangement);
        Assert.Equal(Arm64VectorElementWidth.D, element.VectorElement.Width);
        Assert.Equal(1, element.VectorElement.Index);
        Assert.Equal(Arm64OperandKind.Register, general.Kind);
        Assert.Equal(elementSlot == 0 ? Arm64Register.X2 : Arm64Register.X1, general.Register);
    }

    [Theory]
    [InlineData(0x4D401C41, Arm64VectorElementWidth.B, Arm64ArrangementSpecifier.B, 15)] //ld1 { v1.b }[15], [x2]
    [InlineData(0x4D605841, Arm64VectorElementWidth.H, Arm64ArrangementSpecifier.H, 7)] //ld2 { v1.h, v2.h }[7], [x2]
    [InlineData(0x4D00B041, Arm64VectorElementWidth.S, Arm64ArrangementSpecifier.S, 3)] //st3 { v1.s, v2.s, v3.s }[3], [x2]
    [InlineData(0x4D20A441, Arm64VectorElementWidth.D, Arm64ArrangementSpecifier.D, 1)] //st4 { v1.d, v2.d, v3.d, v4.d }[1], [x2]
    [InlineData(0x4D418441, Arm64VectorElementWidth.D, Arm64ArrangementSpecifier.D, 1)] //ldap1 { v1.d }[1], [x2]
    public void IndexedRegisterListsHaveTheWidthOfTheirElement(uint encoding, Arm64VectorElementWidth width, Arm64ArrangementSpecifier arrangement, int index)
    {
        var registers = Disassembler.DisassembleSingleInstruction(encoding).Op0;

        Assert.Equal(Arm64OperandKind.IndexedRegisterList, registers.Kind);
        Assert.Equal(Arm64Register.V1, registers.Register);
        Assert.Equal(width, registers.VectorElement.Width);
        Assert.Equal(index, registers.VectorElement.Index);
        Assert.Equal(arrangement, registers.Arrangement);
    }

    [Theory]
    [InlineData(0x0F80E000, Arm64VectorElementWidth.S, 0)] //sdot v0.2s, v0.8b, v0.4b[0]
    [InlineData(0x0F6FF041, Arm64VectorElementWidth.S, 1)] //bfdot v1.2s, v2.4h, v15.2h[1]
    [InlineData(0x64A22020, Arm64VectorElementWidth.S, 0)] //fmul z0.s, z1.s, z2.s[0]
    public void SourceElementsHaveAWidth(uint encoding, Arm64VectorElementWidth width, int index)
    {
        var element = Disassembler.DisassembleSingleInstruction(encoding).Op2.VectorElement;

        Assert.Equal(width, element.Width);
        Assert.Equal(index, element.Index);
    }

    [Theory]
    [InlineData(0x4F001420, Arm64Mnemonic.ORR, Arm64MnemonicCategory.SimdVectorMath)] //orr v0.4s, #1
    [InlineData(0x6F001420, Arm64Mnemonic.BIC, Arm64MnemonicCategory.SimdVectorMath)] //bic v0.4s, #1
    [InlineData(0x4EA21C20, Arm64Mnemonic.ORR, Arm64MnemonicCategory.SimdVectorMath)] //orr v0.16b, v1.16b, v2.16b
    [InlineData(0x4F000420, Arm64Mnemonic.MOVI, Arm64MnemonicCategory.SimdConstantToRegister)] //movi v0.4s, #1
    [InlineData(0x6F000420, Arm64Mnemonic.MVNI, Arm64MnemonicCategory.SimdConstantToRegister)] //mvni v0.4s, #1
    public void OnlyMovesPutAConstantInARegister(uint encoding, Arm64Mnemonic mnemonic, Arm64MnemonicCategory category)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.Equal(mnemonic, instruction.Mnemonic);
        Assert.Equal(category, instruction.MnemonicCategory);
    }

    [Theory]
    [InlineData(0x0F000420, Arm64ShiftType.NONE, 0, 0x01)] //movi v0.2s, #1
    [InlineData(0x0F006420, Arm64ShiftType.LSL, 24, 0x01000000)] //movi v0.2s, #1, lsl #24
    [InlineData(0x0F00C420, Arm64ShiftType.MSL, 8, 0x01FF)] //movi v0.2s, #1, msl #8
    [InlineData(0x0F00D420, Arm64ShiftType.MSL, 16, 0x01FFFF)] //movi v0.2s, #1, msl #16
    [InlineData(0x2F00E420, Arm64ShiftType.NONE, 0, 0xFF)] //movi d0, #0xff
    public void ModifiedImmediatesHaveTheirShiftApplied(uint encoding, Arm64ShiftType shiftType, int amount, long value)
    {
        var immediate = Disassembler.DisassembleSingleInstruction(encoding).Op1;

        Assert.Equal(shiftType, immediate.ShiftType);
        Assert.Equal(amount, immediate.ShiftAmount);
        Assert.Equal(value, immediate.Immediate);
        Assert.Equal(value == 0xFF ? 0xFF : 1, immediate.UnshiftedImmediate);
    }

    [Theory]
    [InlineData(0x5E180441)] //mov d1, v2.d[1]
    [InlineData(0x4E183C41)] //mov x1, v2.d[1]
    [InlineData(0x6E180441)] //mov v1.d[1], v2.d[0]
    [InlineData(0x6E205841)] //mvn v1.16b, v2.16b
    [InlineData(0x4EA21C41)] //mov v1.16b, v2.16b
    [InlineData(0x0F20A441)] //sxtl v1.2d, v2.2s
    [InlineData(0x6F08A441)] //uxtl2 v1.8h, v2.16b
    public void AliasesOnlyDropTheirLastOperand(uint encoding)
    {
        var alias = Disassembler.DisassembleSingleInstruction(encoding);
        var architectural = Disassembler.DisassembleSingleInstruction(encoding, false);

        Assert.NotEqual(architectural.Mnemonic, alias.Mnemonic);
        Assert.Equal(architectural.Op0, alias.Op0);
        Assert.Equal(architectural.Op1, alias.Op1);
        for (var i = 2; i < Arm64Instruction.MaxOperandCount; i++)
            Assert.Equal(default, alias.GetOperand(i));
    }
}
