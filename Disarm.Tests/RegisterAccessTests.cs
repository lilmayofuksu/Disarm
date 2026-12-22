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
    [InlineData(0x9A0E2B16, "addpt x22, x24, x14, lsl #2", "X14, X24", "X22")]
    [InlineData(0x9B665FFC, "maddpt x28, xzr, x6, x23", "X6, X23", "X28")]
    [InlineData(0xD5860020, "tchangeb x0, x1, nb", "X1", "X0")]
    [InlineData(0xD528C300, "gicr x0, cdia", "", "X0")]
    [InlineData(0x1F400000, "fmadd d0, d0, d0, d0", "V0", "V0")]
    [InlineData(0x0E000000, "tbl v0.8b, { v0.16b }, v0.8b", "V0", "V0")]
    [InlineData(0x04300000, "add z0.b, z0.b, z16.b", "V0, V16", "V0")]
    [InlineData(0x04002000, "saddv d0, p0, z0.b", "V0, P0", "V0")]
    [InlineData(0x04E0A400, "adr z0.d, [z0.d, z0.d, lsl #1]", "V0", "V0")]
    [InlineData(0x046F7F77, "addsubp z23.h, z27.h, z15.h", "V15, V27", "V23")]
    [InlineData(0x04FD0897, "addpt z23.d, z4.d, z29.d", "V4, V29", "V23")]
    [InlineData(0x05319036, "expand z22.b, p4, z1.b", "V1, P4", "V22")]
    [InlineData(0x056192FC, "compact z28.h, p4, z23.h", "V23, P4", "V28")]
    [InlineData(0x25A1901E, "firstp x30, p4, p0.s", "P0, P4", "X30")]
    [InlineData(0x4526F9A0, "pmull { z0.q, z1.q }, z13.d, z6.d", "V6, V13", "V0, V1")]
    [InlineData(0x45BC0081, "sqshrn z1.h, { z4.s, z5.s }, #0x4", "V4, V5", "V1")]
    [InlineData(0x45FFB409, "luti4 z9.h, { z0.h, z1.h }, z31[3]", "V0, V1, V31", "V9")]
    [InlineData(0x4526AF89, "luti6 z9.b, { z28.b, z29.b }, z6", "V6, V28, V29", "V9")]
    [InlineData(0x9E3A0044, "fcvtas d4, s2", "V2", "V4")]
    [InlineData(0x4EA0DEE7, "famax v7.4s, v23.4s, v0.4s", "V0, V23", "V7")]
    [InlineData(0x6EFFFFAC, "fscale v12.2d, v29.2d, v31.2d", "V29, V31", "V12")]
    [InlineData(0x4E54F518, "fcvtn v24.16b, v8.8h, v20.8h", "V8, V20", "V24")]
    [InlineData(0x6E21781B, "f1cvtl2 v27.8h, v0.16b", "V0", "V27")]
    [InlineData(0x4ECF7387, "luti2 v7.8h, { v28.8h }, v15[7]", "V15, V28", "V7")]
    [InlineData(0x4E5033EC, "luti4 v12.8h, { v31.8h, v0.8h }, v16[1]", "V0, V16, V31", "V12")]
    //The zero register is neither
    [InlineData(0x2522B9BF, "lastp xzr, p14, p13.b", "P13, P14", "")]
    [InlineData(0x33142C5F, "bfi wzr, w2, #12, #12", "X2", "")]
    [InlineData(0xD63F03E0, "blr xzr", "", "X30")]
    //Part of the destination stays
    [InlineData(0x728C3DEC, "movk w12, #0x61ef", "X12", "X12")]
    [InlineData(0x33120290, "bfi w16, w20, #14, #1", "X16, X20", "X16")]
    [InlineData(0x33027773, "bfxil w19, w27, #2, #28", "X19, X27", "X19")]
    [InlineData(0x4E3B41C9, "addhn2 v9.16b, v14.8h, v27.8h", "V9, V14, V27", "V9")]
    [InlineData(0x0EBD41F4, "addhn v20.2s, v15.2d, v29.2d", "V15, V29", "V20")]
    [InlineData(0x4E02F78C, "fcvtn2 v12.16b, v28.4s, v2.4s", "V2, V12, V28", "V12")]
    [InlineData(0x0E14F518, "fcvtn v24.8b, v8.4s, v20.4s", "V8, V20", "V24")]
    [InlineData(0x2F085400, "sli v0.8b, v0.8b, #0x0", "V0", "V0")]
    [InlineData(0x0E001000, "tbx v0.8b, { v0.16b }, v0.8b", "V0", "V0")]
    [InlineData(0x2F009400, "bic v0.4h, #0x0", "V0", "V0")]
    [InlineData(0x4E011C00, "mov v0.b[0], w0", "X0, V0", "V0")]
    //It is a source as well
    [InlineData(0x4E77CD79, "fmla v25.2d, v11.2d, v23.2d", "V11, V23, V25", "V25")]
    [InlineData(0x0FBAE35C, "sdot v28.2s, v26.8b, v26.4b[1]", "V26, V28", "V28")]
    [InlineData(0x4F7E0B59, "fdot v25.8h, v26.16b, v14.2b[7]", "V14, V25, V26", "V25")]
    [InlineData(0x4FC90840, "fmlalt v0.8h, v2.16b, v1.b[9]", "V0, V1, V2", "V0")]
    [InlineData(0x2F1D8A7E, "fmlallbb v30.4s, v19.16b, v5.b[11]", "V5, V19, V30", "V30")]
    [InlineData(0x4E47C4A3, "fmlalltt v3.4s, v5.16b, v7.16b", "V3, V5, V7", "V3")]
    [InlineData(0x6E9DEFF4, "fmmla v20.4s, v31.16b, v29.16b", "V20, V29, V31", "V20")]
    [InlineData(0x6EA91D2D, "bit v13.16b, v9.16b, v9.16b", "V9, V13", "V13")]
    [InlineData(0x5E004200, "sha256h q0, q16, v0.4s", "V0, V16", "V0")]
    [InlineData(0x65D82000, "fadda d0, p0, d0, z0.d", "V0, P0", "V0")]
    [InlineData(0x642A4792, "fdot z18.h, z28.b, z2.b[2]", "V2, V18, V28", "V18")]
    [InlineData(0x6435E046, "fmmla z6.s, z2.b, z21.b", "V2, V6, V21", "V6")]
    [InlineData(0x64F8CF36, "fmlalltt z22.s, z25.b, z0.b[15]", "V0, V22, V25", "V22")]
    [InlineData(0x65CE8B09, "famax z9.d, p2/m, z9.d, z24.d", "V9, V24, P2", "V9")]
    [InlineData(0x65099C4E, "bfscale z14.h, p7/m, z14.h, z2.h", "V2, V14, P7", "V14")]
    [InlineData(0x0430E7E0, "decb x0", "X0", "X0")]
    [InlineData(0xC130CC00, "sclamp { z0.b - z3.b }, z0.b, z16.b", "V0, V1, V2, V3, V16", "V0, V1, V2, V3")]
    [InlineData(0x44D7D1FD, "mlapt z29.d, z15.d, z23.d", "V15, V23, V29", "V29")]
    [InlineData(0x44C6D902, "madpt z2.d, z6.d, z8.d", "V2, V6, V8", "V2")]
    [InlineData(0x445100A4, "sdot z4.h, z5.b, z17.b", "V4, V5, V17", "V4")]
    [InlineData(0x443803AD, "sdot z13.h, z29.b, z0.b[3]", "V0, V13, V29", "V13")]
    [InlineData(0x444CDC82, "uabal z2.h, z4.b, z12.b", "V2, V4, V12", "V2")]
    [InlineData(0x4539FFFA, "pmlal { z26.q, z27.q }, z31.d, z25.d", "V25, V26, V27, V31", "V26, V27")]
    [InlineData(0x453AEABE, "aese { z30.b, z31.b }, { z30.b, z31.b }, z21.q[3]", "V21, V30, V31", "V30, V31")]
    [InlineData(0x4537EB70, "aesemc { z16.b - z19.b }, { z16.b - z19.b }, z27.q[2]", "V16, V17, V18, V19, V27", "V16, V17, V18, V19")]
    //Inactive elements
    [InlineData(0x0416B3EE, "abs z14.b, p4/m, z31.b", "V14, V31, P4", "V14")]
    [InlineData(0x0406B3EE, "abs z14.b, p4/z, z31.b", "V31, P4", "V14")]
    [InlineData(0x05A7898A, "rbit z10.s, p2/m, z12.s", "V10, V12, P2", "V10")]
    [InlineData(0x05A7A98A, "rbit z10.s, p2/z, z12.s", "V12, P2", "V10")]
    [InlineData(0x4488B009, "sqabs z9.s, p4/m, z0.s", "V0, V9, P4", "V9")]
    [InlineData(0x448AB009, "sqabs z9.s, p4/z, z0.s", "V0, P4", "V9")]
    [InlineData(0x04C50711, "subpt z17.d, p1/m, z17.d, z24.d", "V17, V24, P1", "V17")]
    [InlineData(0x4410BE98, "subp z24.b, p7/m, z24.b, z20.b", "V20, V24, P7", "V24")]
    [InlineData(0x0416A000, "abs z0.b, p0/m, z0.b", "V0, P0", "V0")]
    [InlineData(0x04112000, "movprfx z0.b, p0/m, z0.b", "V0, P0", "V0")]
    [InlineData(0x04102000, "movprfx z0.b, p0/z, z0.b", "V0, P0", "V0")]
    [InlineData(0x25104010, "brka p0.b, p0/m, p0.b", "P0", "P0")]
    [InlineData(0x65C9ACA3, "fcvt z3.d, p3/m, z5.h", "V3, V5, P3", "V3")]
    [InlineData(0x64DAA6B9, "fcvt z25.d, p1/z, z21.h", "V21, P1", "V25")]
    [InlineData(0x6512A9E6, "frint32z z6.d, p2/m, z15.d", "V6, V15, P2", "V6")]
    [InlineData(0x641CC5F0, "frint32z z16.d, p1/z, z15.d", "V15, P1", "V16")]
    [InlineData(0x651EBCBA, "flogb z26.d, p7/m, z5.d", "V5, V26, P7", "V26")]
    [InlineData(0x641EEA6B, "flogb z11.d, p2/z, z19.d", "V19, P2", "V11")]
    //The even elements stay in a conversion to the odd ones, whatever happens to the inactive ones
    [InlineData(0x64CAADA7, "fcvtnt z7.s, p3/m, z13.d", "V7, V13, P3", "V7")]
    [InlineData(0x64C2B8CA, "fcvtnt z10.s, p6/z, z6.d", "V6, V10, P6", "V10")]
    [InlineData(0x6402A7C5, "fcvtxnt z5.s, p1/z, z30.d", "V5, V30, P1", "V5")]
    [InlineData(0x6482B099, "bfcvtnt z25.h, p4/z, z4.s", "V4, V25, P4", "V25")]
    [InlineData(0x650A3C87, "fcvtnt z7.b, { z4.s, z5.s }", "V4, V5, V7", "V7")]
    [InlineData(0x650A3415, "fcvtnb z21.b, { z0.s, z1.s }", "V0, V1", "V21")]
    //A conversion from the odd elements writes all of them
    [InlineData(0x64CBA6E6, "fcvtlt z6.d, p1/m, z23.s", "V6, V23, P1", "V6")]
    [InlineData(0x64C3B549, "fcvtlt z9.d, p5/z, z10.s", "V10, P5", "V9")]
    [InlineData(0x65093245, "f1cvtlt z5.h, z18.b", "V18", "V5")]
    [InlineData(0x65CC3A6C, "scvtflt z12.d, z19.s", "V19", "V12")]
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
    [InlineData(0xF41D0017, "cbgt x23, x29, 0x0", "X23, X29", "")]
    [InlineData(0xF5160003, "cbgt x3, #0x2c, 0x0", "X3", "")]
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
    [InlineData(0x5500001F, "retaasppc 0x0", "X30, SP", "")]
    [InlineData(0xD65F0BE3, "retaasppcr x3", "X3, X30, SP", "")]
    [InlineData(0xDAC1A3FE, "paciasppc", "X30, SP", "X30")]
    [InlineData(0xF380001F, "autiasppc 0x0", "X30, SP", "X30")]
    [InlineData(0xDAC190BE, "autiasppcr x5", "X5, X30, SP", "X30")]
    [InlineData(0xDAC18BFE, "pacia171615", "X15, X16, X17", "X17")]
    //System operations
    [InlineData(0xD50E7003, "apas x3", "X3", "")]
    [InlineData(0xD50C8116, "tlbi alle2os, x22", "X22", "")]
    [InlineData(0xD508A330, "plbi perme1is, x16", "X16", "")]
    [InlineData(0xD508C13B, "gic cden, x27", "X27", "")]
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
    [InlineData(0xC04F33F0, "movt zt0[3, mul vl], z16", "V16, ZT0", "ZT0")]
    [InlineData(0xC04F03FB, "movt zt0, z27", "V27, ZT0", "ZT0")]
    [InlineData(0xC09A0213, "luti6 { z19.b, z23.b, z27.b, z31.b }, zt0, { z4 - z6 }", "V4, V5, V6, ZT0", "V19, V23, V27, V31")]
    [InlineData(0xC16AF7F0, "luti6 { z16.h - z19.h }, { z31.h, z0.h }, { z10, z11 }[1]", "V0, V10, V11, V31", "V16, V17, V18, V19")]
    [InlineData(0x81148288, "umop4a za0.s, { z4.h, z5.h }, { z20.h, z21.h }", "V4, V5, V20, V21, ZA", "ZA")]
    [InlineData(0x805A0BB3, "ftmopa za3.s, { z28.s, z29.s }, z26.s, z22[3]", "V22, V26, V28, V29, ZA", "ZA")]
    [InlineData(0xC19B0FE3, "fmlall za.s[w8, 4:7, vgx2], { z30.b, z31.b }, z11.b[13]", "X8, V11, V30, V31, ZA", "ZA")]
    [InlineData(0xC1D90A88, "fvdotb za.s[w8, 0, vgx4], { z20.b, z21.b }, z9.b[1]", "X8, V9, V20, V21, ZA", "ZA")]
    [InlineData(0xC124A19C, "bfscale { z28.h, z29.h }, { z28.h, z29.h }, z4.h", "V4, V28, V29", "V28, V29")]
    [InlineData(0xC1AAE500, "fmul { z0.s, z1.s }, { z8.s, z9.s }, { z10.s, z11.s }", "V8, V9, V10, V11", "V0, V1")]
    [InlineData(0xC1E6E18B, "bf2cvtl { z10.h, z11.h }, z12.b", "V12", "V10, V11")]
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
    [InlineData(0x74020041, "cbgt w1, w2, 0x8", Read, Read, None)]
    [InlineData(0xD5860020, "tchangeb x0, x1, nb", Write, Read, None)]
    [InlineData(0x5500001F, "retaasppc 0x0", None)]
    [InlineData(0xD53B4200, "mrs x0, NZCV", Write, Read)]
    [InlineData(0x4E011C00, "mov v0.b[0], w0", ReadWrite, Read)]
    [InlineData(0x04112000, "movprfx z0.b, p0/m, z0.b", ReadWrite, Read, Read)]
    [InlineData(0x65DEBB85, "fcvtzs z5.d, p6/m, z28.d", ReadWrite, Read, Read)]
    [InlineData(0x64DFC708, "fcvtzs z8.d, p1/z, z24.d", Write, Read, Read)]
    [InlineData(0x6480AFAC, "fcvtnt z12.h, p3/z, z29.s", ReadWrite, Read, Read)]
    [InlineData(0x658D3344, "fcvtzsn z4.h, { z26.s, z27.s }", Write, Read)]
    [InlineData(0x0416B3EE, "abs z14.b, p4/m, z31.b", ReadWrite, Read, Read)]
    [InlineData(0x0406B3EE, "abs z14.b, p4/z, z31.b", Write, Read, Read)]
    [InlineData(0x44C6D902, "madpt z2.d, z6.d, z8.d", ReadWrite, Read, Read)]
    [InlineData(0x4539FFFA, "pmlal { z26.q, z27.q }, z31.d, z25.d", ReadWrite, Read, Read)]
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
