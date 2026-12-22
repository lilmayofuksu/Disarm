using System.Globalization;
using Disarm.Checker;
using Disarm.InternalDisassembly;

namespace Disarm.Tests;

public class RegisterAccessTests
{
    private const Arm64OperandAccess None = Arm64OperandAccess.None;
    private const Arm64OperandAccess Read = Arm64OperandAccess.Read;
    private const Arm64OperandAccess Write = Arm64OperandAccess.Write;
    private const Arm64OperandAccess ReadWrite = Read | Write;

    [Theory]
    //The first operand is written, the others are read
    [InlineData(0x1A060224, "adc w4, w17, w6", "X6, X17, NZCV", "X4")]
    [InlineData(0x1B147DF3, "mul w19, w15, w20", "X15, X20", "X19")]
    [InlineData(0x11015448, "add w8, w2, #0x55", "X2", "X8")]
    [InlineData(0x1F400000, "fmadd d0, d0, d0, d0", "V0", "V0")]
    [InlineData(0x0E000000, "tbl v0.8b, { v0.16b }, v0.8b", "V0", "V0")]
    [InlineData(0x04300000, "add z0.b, z0.b, z16.b", "V0, V16", "V0")]
    [InlineData(0x04002000, "saddv d0, p0, z0.b", "V0, P0", "V0")]
    [InlineData(0x04E0A400, "adr z0.d, [z0.d, z0.d, lsl #1]", "V0", "V0")]
    //The zero register is neither
    [InlineData(0x33142C5F, "bfi wzr, w2, #12, #12", "X2", "")]
    [InlineData(0xD63F03E0, "blr xzr", "", "X30")]
    //Part of the destination stays
    [InlineData(0x728C3DEC, "movk w12, #0x61ef", "X12", "X12")]
    [InlineData(0x33120290, "bfi w16, w20, #14, #1", "X16, X20", "X16")]
    [InlineData(0x33027773, "bfxil w19, w27, #2, #28", "X19, X27", "X19")]
    [InlineData(0x4E3B41C9, "addhn2 v9.16b, v14.8h, v27.8h", "V9, V14, V27", "V9")]
    [InlineData(0x0EBD41F4, "addhn v20.2s, v15.2d, v29.2d", "V15, V29", "V20")]
    [InlineData(0x2F085400, "sli v0.8b, v0.8b, #0x0", "V0", "V0")]
    [InlineData(0x0E001000, "tbx v0.8b, { v0.16b }, v0.8b", "V0", "V0")]
    [InlineData(0x2F009400, "bic v0.4h, #0x0", "V0", "V0")]
    [InlineData(0x4E011C00, "mov v0.b[0], w0", "X0, V0", "V0")]
    //It is a source as well
    [InlineData(0x4E77CD79, "fmla v25.2d, v11.2d, v23.2d", "V11, V23, V25", "V25")]
    [InlineData(0x0FBAE35C, "sdot v28.2s, v26.8b, v26.4b[1]", "V26, V28", "V28")]
    [InlineData(0x6EA91D2D, "bit v13.16b, v9.16b, v9.16b", "V9, V13", "V13")]
    [InlineData(0x5E004200, "sha256h q0, q16, v0.4s", "V0, V16", "V0")]
    [InlineData(0x65D82000, "fadda d0, p0, d0, z0.d", "V0, P0", "V0")]
    [InlineData(0x0430E7E0, "decb x0", "X0", "X0")]
    [InlineData(0xC130CC00, "sclamp { z0.b - z3.b }, z0.b, z16.b", "V0, V1, V2, V3, V16", "V0, V1, V2, V3")]
    //Inactive elements
    [InlineData(0x0416A000, "abs z0.b, p0/m, z0.b", "V0, P0", "V0")]
    [InlineData(0x04112000, "movprfx z0.b, p0/m, z0.b", "V0, P0", "V0")]
    [InlineData(0x04102000, "movprfx z0.b, p0/z, z0.b", "V0, P0", "V0")]
    [InlineData(0x25104010, "brka p0.b, p0/m, p0.b", "P0", "P0")]
    //Flags
    [InlineData(0x31120010, "adds w16, w0, #0x480", "X0", "X16, NZCV")]
    [InlineData(0xF10DC6FF, "cmp x23, #0x371", "X23", "NZCV")]
    [InlineData(0x6B0A029F, "cmp w20, w10", "X10, X20", "NZCV")]
    [InlineData(0x7A1C0001, "sbcs w1, w0, w28", "X0, X28, NZCV", "X1, NZCV")]
    [InlineData(0x7A580B63, "ccmp w27, #0x18, #0x3, eq", "X27, NZCV", "NZCV")]
    [InlineData(0x1A93E3C8, "csel w8, w30, w19, al", "X19, X30, NZCV", "X8")]
    [InlineData(0x1A9FB7EE, "cset w14, ge", "NZCV", "X14")]
    [InlineData(0x5400000A, "b.ge 0x0", "NZCV", "")]
    [InlineData(0x34000000, "cbz w0, 0x0", "X0", "")]
    [InlineData(0xBA0484CD, "rmif x6, #0x9, #0xd", "X6, NZCV", "NZCV")]
    [InlineData(0x3A00080D, "setf8 w0", "X0, NZCV", "NZCV")]
    [InlineData(0xD500401F, "cfinv", "NZCV", "NZCV")]
    [InlineData(0x1E702008, "fcmp d0, #0.0", "V0", "NZCV")]
    [InlineData(0x1E70E400, "fccmp d0, d16, #0x0, al", "V0, V16, NZCV", "NZCV")]
    [InlineData(0x1E7E0000, "fjcvtzs w0, d0", "V0", "X0, NZCV")]
    [InlineData(0x25108000, "cmpeq p0.b, p0/z, z0.b, #-0x10", "V0, P0", "P0, NZCV")]
    [InlineData(0x2550C000, "ptest p0, p0.b", "P0", "NZCV")]
    [InlineData(0x253F0C00, "whilelo p0.b, w0, wzr", "X0", "P0, NZCV")]
    [InlineData(0x25504000, "brkas p0.b, p0/z, p0.b", "P0", "P0, NZCV")]
    [InlineData(0x25B02000, "ctermeq w0, w16", "X0, X16, NZCV", "NZCV")]
    [InlineData(0xD53B4200, "mrs x0, NZCV", "NZCV", "X0")]
    //Registers that aren't operands
    [InlineData(0x94000000, "bl 0x0", "", "X30")]
    [InlineData(0xD63F0000, "blr x0", "X0", "X30")]
    [InlineData(0xD65F03C0, "ret", "X30", "")]
    [InlineData(0xD65F0000, "ret x0", "X0", "")]
    [InlineData(0xD65F0BFF, "retaa", "X30, SP", "")]
    [InlineData(0xD503233F, "paciasp", "X30, SP", "X30")]
    [InlineData(0xD503235F, "pacibz", "X30", "X30")]
    [InlineData(0xD503211F, "pacia1716", "X16, X17", "X17")]
    [InlineData(0x2519F000, "rdffr p0.b", "FFR", "P0")]
    [InlineData(0x2558F000, "rdffrs p0.b, p0/z", "P0, FFR", "P0, NZCV")]
    [InlineData(0x252C9000, "setffr", "", "FFR")]
    [InlineData(0x25289000, "wrffr p0.b", "P0", "FFR")]
    [InlineData(0xC44063E0, "ldff1b { z0.d }, p0/z, [sp, z0.d, sxtw]", "SP, V0, P0, FFR", "V0, FFR")]
    //Addresses
    [InlineData(0x3C578FEB, "ldr b11, [sp, #-0x88]!", "SP", "SP, V11")]
    [InlineData(0x99C00BE6, "ldapr w6, [sp], #4", "SP", "X6, SP")]
    [InlineData(0x6DB8DFEE, "stp d14, d23, [sp, #-0x78]!", "SP, V14, V23", "SP")]
    [InlineData(0x3D491FFF, "ldr b31, [sp, #0x247]", "SP", "V31")]
    [InlineData(0xF87FFFEB, "ldraa x11, [sp, #-0x8]!", "SP", "X11, SP")]
    [InlineData(0xF8AB7BFB, "rprfm #0x1b, x11, [sp]", "X11, SP", "")]
    [InlineData(0xD96303E5, "ldg x5, [sp, #0x300]", "X5, SP", "X5")]
    [InlineData(0xE408E3E0, "st1b { z0.b }, p0, [sp, #-0x8, mul vl]", "SP, V0, P0", "")]
    //Exclusive and atomic instructions
    [InlineData(0x882C1089, "stxp w12, w9, w4, [x4]", "X4, X9", "X12")]
    [InlineData(0x88BC7D8B, "cas w28, w11, [x12]", "X11, X12, X28", "X28")]
    [InlineData(0x08247C08, "casp w4, w5, w8, w9, [x0]", "X0, X4, X5, X8, X9", "X4, X5")]
    [InlineData(0xB836022D, "ldadd w22, w13, [x17]", "X17, X22", "X13")]
    [InlineData(0xB823037F, "stadd w3, [x27]", "X3, X27", "")]
    [InlineData(0x192C8000, "swpp x0, x12, [x0]", "X0, X12", "X0, X12")]
    [InlineData(0x38209004, "rcwclr x0, x4, [x0]", "X0", "X4, NZCV")]
    [InlineData(0x19220D10, "rcwcasp x2, x3, x16, x17, [x8]", "X2, X3, X8, X16, X17", "X2, X3, NZCV")]
    [InlineData(0xF83FD00C, "ld64b x12, [x0]", "X0", "X12, X13, X14, X15, X16, X17, X18, X19")]
    [InlineData(0xF835B0C0, "st64bv x21, x0, [x6]", "X0, X1, X2, X3, X4, X5, X6, X7", "X21")]
    [InlineData(0xBC300041, "ldfadd s16, s1, [x2]", "X2, V16", "V1")]
    [InlineData(0x3CF3602D, "ldbfmaxnmal h19, h13, [x1]", "X1, V19", "V13")]
    [InlineData(0xFC7BE3DF, "stfmaxnml d27, [x30]", "X30, V27", "")]
    [InlineData(0x3C27E0BF, "stbfmaxnm h7, [x5]", "X5, V7", "")]
    //Unprivileged accesses
    [InlineData(0xE8F267D5, "ldtp x21, x25, [x30], #-0xe0", "X30", "X21, X25, X30")]
    [InlineData(0xEC75C009, "ldtnp q9, q16, [x0, #-0x150]", "X0", "V9, V16")]
    [InlineData(0xEC8185C5, "sttp q5, q1, [x14], #0x30", "X14, V1, V5", "X14")]
    [InlineData(0xE80A5C44, "sttnp x4, x23, [x2, #0xa0]", "X2, X4, X23", "")]
    [InlineData(0x895DFFEB, "ldatxr w11, [sp]", "SP", "X11")]
    [InlineData(0xC90DDDC9, "stltxr w13, x9, [x14]", "X9, X14", "X13")]
    [InlineData(0xC9972B58, "cast x23, x24, [x26]", "X23, X24, X26", "X23")]
    [InlineData(0x49C00428, "caspat x0, x1, x8, x9, [x1]", "X0, X1, X8, X9", "X0, X1")]
    [InlineData(0x596E05B1, "ldtaddl x14, x17, [x13]", "X13, X14", "X17")]
    [InlineData(0x59B037E8, "ldtseta x16, x8, [sp]", "X16, SP", "X8")]
    [InlineData(0x59BE852F, "swpta x30, x15, [x9]", "X9, X30", "X15")]
    [InlineData(0x597A17DF, "sttclrl x26, [x30]", "X26, X30", "")]
    //Pairs that are loaded and stored as one
    [InlineData(0xD95A7886, "ldapp x6, x26, [x4]", "X4", "X6, X26")]
    [InlineData(0xD9165AEE, "stlp x14, x22, [x23]", "X14, X22, X23", "")]
    //Memory copies and sets
    [InlineData(0x1D0E0670, "cpyp [x16]!, [x14]!, x19!", "X14, X16, X19", "X14, X16, X19, NZCV")]
    [InlineData(0x1D5405C0, "cpym [x0]!, [x20]!, x14!", "X0, X14, X20, NZCV", "X0, X14, X20")]
    [InlineData(0x19C10688, "setp [x8]!, x20!, x1", "X1, X8, X20", "X8, X20, NZCV")]
    [InlineData(0x19DF46DC, "setm [x28]!, x22!, xzr", "X22, X28, NZCV", "X22, X28")]
    [InlineData(0x1DC10190, "setgop [x16]!, x12!", "X12, X16", "X12, X16, NZCV")]
    [InlineData(0x1DC9B3E8, "setgoetn [x8]!, xzr!", "X8, NZCV", "X8")]
    //SME
    [InlineData(0x80C00000, "fmopa za0.d, p0/m, p0/m, z0.d, z0.d", "V0, P0, ZA", "ZA")]
    [InlineData(0xC0020000, "mov z0.b, p0/m, za0h.b[w12, 0]", "X12, V0, P0, ZA", "V0")]
    [InlineData(0xC0020200, "movaz z0.b, za0h.b[w12, 0]", "X12, ZA", "V0, ZA")]
    [InlineData(0xC1701810, "add za.d[w8, 0, vgx4], { z0.d - z3.d }, z0.d", "X8, V0, V1, V2, V3, ZA", "ZA")]
    //The list continues at the first register after the last
    [InlineData(0xC1301BB0, "add za.s[w8, 0, vgx4], { z29.s, z30.s, z31.s, z0.s }, z0.s", "X8, V0, V29, V30, V31, ZA", "ZA")]
    [InlineData(0xE10003E1, "ldr za[w12, 1], [sp, #0x1, mul vl]", "X12, SP, ZA", "ZA")]
    [InlineData(0xE12003E0, "str za[w12, 0], [sp]", "X12, SP, ZA", "")]
    [InlineData(0xC008000F, "zero {za0.d, za1.d, za2.d, za3.d}", "ZA", "ZA")]
    [InlineData(0xC00800FF, "zero {za}", "", "ZA")]
    [InlineData(0xC0480001, "zero { zt0 }", "", "ZT0")]
    [InlineData(0xC0CC0000, "luti2 z0.b, zt0, z0[0]", "V0, ZT0", "V0")]
    [InlineData(0xC09C8000, "luti2 { z0.b, z4.b, z8.b, z12.b }, zt0, z0[0]", "V0, ZT0", "V0, V4, V8, V12")]
    [InlineData(0xC04C03E0, "movt x0, zt0[0]", "ZT0", "X0")]
    [InlineData(0xA04183E0, "ld1b { z0.b - z3.b }, pn8/z, [sp, #0x4, mul vl]", "SP, P8", "V0, V1, V2, V3")]
    public void FindsRegisters(uint encoding, string assembly, string read, string written)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);

        Assert.True(AssemblyText.AreEquivalent(assembly, instruction.ToAssemblyString()), instruction.ToAssemblyString());
        Assert.Equal(read, GetNames(instruction.GetReadRegisters()));
        Assert.Equal(written, GetNames(instruction.GetWrittenRegisters()));
    }

    [Theory]
    [InlineData(0x1A060224, "adc w4, w17, w6", Write, Read, Read)]
    [InlineData(0x31120010, "adds w16, w0, #0x480", Write, Read, None)]
    [InlineData(0xF10DC6FF, "cmp x23, #0x371", Read, None)]
    [InlineData(0x728C3DEC, "movk w12, #0x61ef", ReadWrite, None)]
    [InlineData(0x34000000, "cbz w0, 0x0", Read, None)]
    [InlineData(0xD53B4200, "mrs x0, NZCV", Write, Read)]
    [InlineData(0x4E011C00, "mov v0.b[0], w0", ReadWrite, Read)]
    [InlineData(0x04112000, "movprfx z0.b, p0/m, z0.b", ReadWrite, Read, Read)]
    [InlineData(0x3C578FEB, "ldr b11, [sp, #-0x88]!", Write, Read)]
    [InlineData(0x6DB8DFEE, "stp d14, d23, [sp, #-0x78]!", Read, Read, Write)]
    [InlineData(0xF8AB7BFB, "rprfm #0x1b, x11, [sp]", None, Read, None)]
    [InlineData(0x882C1089, "stxp w12, w9, w4, [x4]", Write, Read, Read, Write)]
    [InlineData(0x88BC7D8B, "cas w28, w11, [x12]", ReadWrite, Read, ReadWrite)]
    [InlineData(0xB836022D, "ldadd w22, w13, [x17]", Read, Write, ReadWrite)]
    [InlineData(0xBC300041, "ldfadd s16, s1, [x2]", Read, Write, ReadWrite)]
    [InlineData(0xFC7BE3DF, "stfmaxnml d27, [x30]", Read, ReadWrite)]
    [InlineData(0xE8F267D5, "ldtp x21, x25, [x30], #-0xe0", Write, Write, Read)]
    [InlineData(0xC90DDDC9, "stltxr w13, x9, [x14]", Write, Read, Write)]
    [InlineData(0xC9972B58, "cast x23, x24, [x26]", ReadWrite, Read, ReadWrite)]
    [InlineData(0x49C00428, "caspat x0, x1, x8, x9, [x1]", ReadWrite, ReadWrite, Read, Read, ReadWrite)]
    [InlineData(0x597A17DF, "sttclrl x26, [x30]", Read, ReadWrite)]
    [InlineData(0xD9165AEE, "stlp x14, x22, [x23]", Read, Read, Write)]
    [InlineData(0xD8601378, "prfm ir, 0xc026c", None, None)]
    [InlineData(0x1D0E0670, "cpyp [x16]!, [x14]!, x19!", Write, Read, ReadWrite)]
    [InlineData(0x1DC10190, "setgop [x16]!, x12!", Write, ReadWrite)]
    [InlineData(0xC0020200, "movaz z0.b, za0h.b[w12, 0]", Write, ReadWrite)]
    [InlineData(0xC008000F, "zero {za0.d, za1.d, za2.d, za3.d}", ReadWrite)]
    [InlineData(0xC00800FF, "zero {za}", Write)]
    public void FindsOperandAccess(uint encoding, string assembly, params Arm64OperandAccess[] expected)
    {
        var instruction = Disassembler.DisassembleSingleInstruction(encoding);
        var actual = Enumerable.Range(0, instruction.OperandCount).Select(instruction.GetOperandAccess);

        Assert.True(AssemblyText.AreEquivalent(assembly, instruction.ToAssemblyString()), instruction.ToAssemblyString());
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void HasNoAccessForEmptyOperands()
    {
        var instruction = Disassembler.DisassembleSingleInstruction(0xD65F03C0); //ret

        for (var i = 0; i < 6; i++)
            Assert.Equal(None, instruction.GetOperandAccess(i));
    }

    [Theory]
    [MemberData(nameof(VectorTests.VectorFiles), MemberType = typeof(VectorTests))]
    public void AliasesAccessTheSameRegisters(string group)
    {
        var failures = new List<string>();
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Vectors", group + ".txt")))
        {
            var encoding = uint.Parse(line.AsSpan(0, 8), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            var aliased = Disassembler.DisassembleSingleInstruction(encoding);
            var plain = Disassembler.DisassembleSingleInstruction(encoding, false);

            if (aliased.GetReadRegisters() != plain.GetReadRegisters() || aliased.GetWrittenRegisters() != plain.GetWrittenRegisters())
                failures.Add($"{encoding:x8}: {aliased.ToAssemblyString()} and {plain.ToAssemblyString()}");
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failed:\n{string.Join('\n', failures.Take(20))}");
    }

    [Theory]
    [InlineData(Arm64Register.W3, Arm64Register.X3)]
    [InlineData(Arm64Register.WSP, Arm64Register.SP)]
    [InlineData(Arm64Register.B1, Arm64Register.V1)]
    [InlineData(Arm64Register.H1, Arm64Register.V1)]
    [InlineData(Arm64Register.S1, Arm64Register.V1)]
    [InlineData(Arm64Register.D1, Arm64Register.V1)]
    [InlineData(Arm64Register.Z1, Arm64Register.V1)]
    [InlineData(Arm64Register.PN9, Arm64Register.P9)]
    public void SetContainsEveryViewOfARegister(Arm64Register view, Arm64Register whole)
    {
        var set = Arm64RegisterSet.Empty.With(view);

        Assert.True(set.Contains(view));
        Assert.True(set.Contains(whole));
        Assert.Equal(1, set.Count);
        Assert.Equal(new[] { whole }, GetRegisters(set));
    }

    [Theory]
    [InlineData(Arm64Register.XZR)]
    [InlineData(Arm64Register.WZR)]
    [InlineData(Arm64Register.INVALID)]
    public void SetNeverContainsTheZeroRegister(Arm64Register register)
    {
        var set = Arm64RegisterSet.Empty.With(register);

        Assert.True(set.IsEmpty);
        Assert.False(set.Contains(register));
        Assert.Equal("{ }", set.ToString());
    }

    [Fact]
    public void CombinesSets()
    {
        var first = Arm64RegisterSet.Empty.With(Arm64Register.X30).With(Arm64Register.V31).With(Arm64Register.NZCV);
        var second = Arm64RegisterSet.Empty.With(Arm64Register.W30).With(Arm64Register.P0);

        Assert.Equal("{ X30, V31, P0, NZCV }", first.Union(second).ToString());
        Assert.Equal("{ X30 }", first.Intersect(second).ToString());
        Assert.Equal("{ V31, NZCV }", first.Except(second).ToString());
        Assert.Equal(second.Union(first), first.Union(second));
        Assert.NotEqual(first, second);
        Assert.Equal(3, first.Count);
    }

    private static string GetNames(Arm64RegisterSet set) => string.Join(", ", GetRegisters(set));

    private static List<Arm64Register> GetRegisters(Arm64RegisterSet set)
    {
        var registers = new List<Arm64Register>();
        foreach (var register in set)
            registers.Add(register);
        return registers;
    }
}
