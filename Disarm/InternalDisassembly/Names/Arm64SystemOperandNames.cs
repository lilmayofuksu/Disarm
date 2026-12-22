namespace Disarm.InternalDisassembly;

//PSTATE fields and system operations are op1:CRn:CRm:op2, the way they are encoded
internal static class Arm64SystemOperandNames
{
    //The lowest bit of CRn, which adds the nXS qualifier to a TLB invalidation, and the highest bit of CRm, which does it for a permission lookaside buffer
    private const long TlbNxsBit = 0b000_0001_0000_000;
    private const long PermissionNxsBit = 0b000_0000_1000_000;

    /// <summary>
    /// The bits of CRm that hold the new value rather than select the field are zero.
    /// </summary>
    public static string? ResolveProcessStateField(long value) => value switch
    {
        0b000_0100_0000_011 => "UAO",
        0b000_0100_0000_100 => "PAN",
        0b000_0100_0000_101 => "SPSel",
        0b001_0100_0000_000 => "ALLINT",
        0b001_0100_0010_000 => "PM",
        0b011_0100_0000_001 => "SSBS",
        0b011_0100_0000_010 => "DIT",
        0b011_0100_0000_100 => "TCO",
        0b011_0100_0000_110 => "DAIFSet",
        0b011_0100_0000_111 => "DAIFClr",
        0b011_0100_0010_011 => "SVCRSM",
        0b011_0100_0100_011 => "SVCRZA",
        0b011_0100_0110_011 => "SVCRSMZA",
        _ => null,
    };

    public static string? ResolveBarrierOption(long value) => value switch
    {
        0b0001 => "oshld",
        0b0010 => "oshst",
        0b0011 => "osh",
        0b0101 => "nshld",
        0b0110 => "nshst",
        0b0111 => "nsh",
        0b1001 => "ishld",
        0b1010 => "ishst",
        0b1011 => "ish",
        0b1101 => "ld",
        0b1110 => "st",
        0b1111 => "sy",
        _ => null,
    };

    public static string? ResolveBarrierOptionNxs(long value) => value switch
    {
        16 => "oshnxs",
        20 => "nshnxs",
        24 => "ishnxs",
        28 => "synxs",
        _ => null,
    };

    public static string? ResolveInstructionBarrierOption(long value) => value == 0b1111 ? "sy" : null;

    /// <summary>
    /// These barriers are hints, and the value is the number of the hint.
    /// </summary>
    public static string? ResolveTraceBarrierOption(long value) => value is 0b0010_001 or 0b0010_010 ? "csync" : null;

    public static string? ResolveGuardedControlStackBarrierOption(long value) => value == 0b0010_011 ? "dsync" : null;

    /// <summary>
    /// The value is the number of the hint.
    /// </summary>
    public static string? ResolveSharedMemoryHintOption(long value) => value switch
    {
        0b0110_000 => "keep",
        0b0110_001 => "strm",
        0b0110_011 => "ph",
        _ => null,
    };

    public static string? ResolveTIndexHint(long value) => value == 1 ? "nb" : null;

    public static string? ResolveBranchTargetKind(long value) => value switch
    {
        0b00 => "r",
        0b01 => "c",
        0b10 => "j",
        0b11 => "jc",
        _ => null,
    };

    public static string? ResolveAddressTranslation(long value) => value switch
    {
        0b000_0111_1000_000 => "s1e1r",
        0b000_0111_1000_001 => "s1e1w",
        0b000_0111_1000_010 => "s1e0r",
        0b000_0111_1000_011 => "s1e0w",
        0b000_0111_1001_000 => "s1e1rp",
        0b000_0111_1001_001 => "s1e1wp",
        0b000_0111_1001_010 => "s1e1a",
        0b100_0111_1000_000 => "s1e2r",
        0b100_0111_1000_001 => "s1e2w",
        0b100_0111_1000_100 => "s12e1r",
        0b100_0111_1000_101 => "s12e1w",
        0b100_0111_1000_110 => "s12e0r",
        0b100_0111_1000_111 => "s12e0w",
        0b100_0111_1001_010 => "s1e2a",
        0b110_0111_1000_000 => "s1e3r",
        0b110_0111_1000_001 => "s1e3w",
        0b110_0111_1001_010 => "s1e3a",
        _ => null,
    };

    public static string? ResolveDataCacheOperation(long value) => value switch
    {
        0b000_0111_0110_001 => "ivac",
        0b000_0111_0110_010 => "isw",
        0b000_0111_0110_011 => "igvac",
        0b000_0111_0110_100 => "igsw",
        0b000_0111_0110_101 => "igdvac",
        0b000_0111_0110_110 => "igdsw",
        0b000_0111_1010_010 => "csw",
        0b000_0111_1010_100 => "cgsw",
        0b000_0111_1010_110 => "cgdsw",
        0b000_0111_1110_010 => "cisw",
        0b000_0111_1110_100 => "cigsw",
        0b000_0111_1110_110 => "cigdsw",
        0b000_0111_1111_001 => "civaps",
        0b000_0111_1111_101 => "cigdvaps",
        0b011_0111_0100_001 => "zva",
        0b011_0111_0100_011 => "gva",
        0b011_0111_0100_100 => "gzva",
        0b011_0111_0100_101 => "zgbva",
        0b011_0111_0100_111 => "gbva",
        0b011_0111_1010_001 => "cvac",
        0b011_0111_1010_011 => "cgvac",
        0b011_0111_1010_101 => "cgdvac",
        0b011_0111_1011_000 => "cvaoc",
        0b011_0111_1011_001 => "cvau",
        0b011_0111_1011_111 => "cgdvaoc",
        0b011_0111_1100_001 => "cvap",
        0b011_0111_1100_011 => "cgvap",
        0b011_0111_1100_101 => "cgdvap",
        0b011_0111_1101_001 => "cvadp",
        0b011_0111_1101_011 => "cgvadp",
        0b011_0111_1101_101 => "cgdvadp",
        0b011_0111_1110_001 => "civac",
        0b011_0111_1110_011 => "cigvac",
        0b011_0111_1110_101 => "cigdvac",
        0b011_0111_1111_000 => "civaoc",
        0b011_0111_1111_111 => "cigdvaoc",
        0b100_0111_1110_000 => "cipae",
        0b100_0111_1110_111 => "cigdpae",
        0b110_0111_1110_001 => "cipapa",
        0b110_0111_1110_101 => "cigdpapa",
        _ => null,
    };

    public static string? ResolveInstructionCacheOperation(long value) => value switch
    {
        0b000_0111_0001_000 => "ialluis",
        0b000_0111_0101_000 => "iallu",
        0b011_0111_0101_001 => "ivau",
        _ => null,
    };

    public static string? ResolveTlbInvalidation(long value)
    {
        if (ResolveGranuleInvalidation(value) is { } granuleName)
            return granuleName;

        var name = ResolveTranslationInvalidation(value);
        return name != null && (value & TlbNxsBit) != 0 ? name + "nxs" : name;
    }

    public static bool IsTlbInvalidation(long value) => (ResolveGranuleInvalidation(value) ?? ResolveTranslationInvalidation(value)) != null;

    /// <summary>
    /// The invalidations of physical addresses, which are cached with the granule protection they have. They come without an nXS variant.
    /// </summary>
    public static string? ResolveGranuleInvalidation(long value) => value switch
    {
        0b110_1000_0001_100 => "paallos",
        0b110_1000_0100_011 => "rpaos",
        0b110_1000_0100_111 => "rpalos",
        0b110_1000_0111_100 => "paall",
        _ => null,
    };

    private static string? ResolveTranslationInvalidation(long value) => (value & ~TlbNxsBit) switch
    {
        0b000_1000_0001_000 => "vmalle1os",
        0b000_1000_0001_001 => "vae1os",
        0b000_1000_0001_010 => "aside1os",
        0b000_1000_0001_011 => "vaae1os",
        0b000_1000_0001_101 => "vale1os",
        0b000_1000_0001_111 => "vaale1os",
        0b000_1000_0010_001 => "rvae1is",
        0b000_1000_0010_011 => "rvaae1is",
        0b000_1000_0010_101 => "rvale1is",
        0b000_1000_0010_111 => "rvaale1is",
        0b000_1000_0011_000 => "vmalle1is",
        0b000_1000_0011_001 => "vae1is",
        0b000_1000_0011_010 => "aside1is",
        0b000_1000_0011_011 => "vaae1is",
        0b000_1000_0011_101 => "vale1is",
        0b000_1000_0011_111 => "vaale1is",
        0b000_1000_0101_001 => "rvae1os",
        0b000_1000_0101_011 => "rvaae1os",
        0b000_1000_0101_101 => "rvale1os",
        0b000_1000_0101_111 => "rvaale1os",
        0b000_1000_0110_001 => "rvae1",
        0b000_1000_0110_011 => "rvaae1",
        0b000_1000_0110_101 => "rvale1",
        0b000_1000_0110_111 => "rvaale1",
        0b000_1000_0111_000 => "vmalle1",
        0b000_1000_0111_001 => "vae1",
        0b000_1000_0111_010 => "aside1",
        0b000_1000_0111_011 => "vaae1",
        0b000_1000_0111_101 => "vale1",
        0b000_1000_0111_111 => "vaale1",
        0b100_1000_0000_001 => "ipas2e1is",
        0b100_1000_0000_010 => "ripas2e1is",
        0b100_1000_0000_101 => "ipas2le1is",
        0b100_1000_0000_110 => "ripas2le1is",
        0b100_1000_0001_000 => "alle2os",
        0b100_1000_0001_001 => "vae2os",
        0b100_1000_0001_100 => "alle1os",
        0b100_1000_0001_101 => "vale2os",
        0b100_1000_0001_110 => "vmalls12e1os",
        0b100_1000_0010_001 => "rvae2is",
        0b100_1000_0010_010 => "vmallws2e1is",
        0b100_1000_0010_101 => "rvale2is",
        0b100_1000_0011_000 => "alle2is",
        0b100_1000_0011_001 => "vae2is",
        0b100_1000_0011_100 => "alle1is",
        0b100_1000_0011_101 => "vale2is",
        0b100_1000_0011_110 => "vmalls12e1is",
        0b100_1000_0100_000 => "ipas2e1os",
        0b100_1000_0100_001 => "ipas2e1",
        0b100_1000_0100_010 => "ripas2e1",
        0b100_1000_0100_011 => "ripas2e1os",
        0b100_1000_0100_100 => "ipas2le1os",
        0b100_1000_0100_101 => "ipas2le1",
        0b100_1000_0100_110 => "ripas2le1",
        0b100_1000_0100_111 => "ripas2le1os",
        0b100_1000_0101_001 => "rvae2os",
        0b100_1000_0101_010 => "vmallws2e1os",
        0b100_1000_0101_101 => "rvale2os",
        0b100_1000_0110_001 => "rvae2",
        0b100_1000_0110_010 => "vmallws2e1",
        0b100_1000_0110_101 => "rvale2",
        0b100_1000_0111_000 => "alle2",
        0b100_1000_0111_001 => "vae2",
        0b100_1000_0111_100 => "alle1",
        0b100_1000_0111_101 => "vale2",
        0b100_1000_0111_110 => "vmalls12e1",
        0b110_1000_0001_000 => "alle3os",
        0b110_1000_0001_001 => "vae3os",
        0b110_1000_0001_101 => "vale3os",
        0b110_1000_0010_001 => "rvae3is",
        0b110_1000_0010_101 => "rvale3is",
        0b110_1000_0011_000 => "alle3is",
        0b110_1000_0011_001 => "vae3is",
        0b110_1000_0011_101 => "vale3is",
        0b110_1000_0101_001 => "rvae3os",
        0b110_1000_0101_101 => "rvale3os",
        0b110_1000_0110_001 => "rvae3",
        0b110_1000_0110_101 => "rvale3",
        0b110_1000_0111_000 => "alle3",
        0b110_1000_0111_001 => "vae3",
        0b110_1000_0111_101 => "vale3",
        _ => null,
    };

    public static string? ResolvePermissionLookasideBufferInvalidation(long value)
    {
        if (ResolvePermissionInvalidationWithoutNxs(value & ~PermissionNxsBit) is not { } name)
            return null;

        return (value & PermissionNxsBit) != 0 ? name + "nxs" : name;
    }

    public static bool IsPermissionLookasideBufferInvalidation(long value) => ResolvePermissionInvalidationWithoutNxs(value & ~PermissionNxsBit) != null;

    private static string? ResolvePermissionInvalidationWithoutNxs(long value) => value switch
    {
        0b000_1010_0001_000 => "vmalle1os",
        0b000_1010_0001_001 => "perme1os",
        0b000_1010_0001_010 => "aside1os",
        0b000_1010_0001_011 => "permae1os",
        0b000_1010_0011_000 => "vmalle1is",
        0b000_1010_0011_001 => "perme1is",
        0b000_1010_0011_010 => "aside1is",
        0b000_1010_0011_011 => "permae1is",
        0b000_1010_0111_000 => "vmalle1",
        0b000_1010_0111_001 => "perme1",
        0b000_1010_0111_010 => "aside1",
        0b000_1010_0111_011 => "permae1",
        0b100_1010_0001_000 => "alle2os",
        0b100_1010_0001_001 => "perme2os",
        0b100_1010_0001_100 => "alle1os",
        0b100_1010_0011_000 => "alle2is",
        0b100_1010_0011_001 => "perme2is",
        0b100_1010_0011_100 => "alle1is",
        0b100_1010_0111_000 => "alle2",
        0b100_1010_0111_001 => "perme2",
        0b100_1010_0111_100 => "alle1",
        0b110_1010_0001_000 => "alle3os",
        0b110_1010_0001_001 => "perme3os",
        0b110_1010_0011_000 => "alle3is",
        0b110_1010_0011_001 => "perme3is",
        0b110_1010_0111_000 => "alle3",
        0b110_1010_0111_001 => "perme3",
        _ => null,
    };

    /// <summary>
    /// The operations of GICR are read with SYSL, the others are written with SYS. None of them have the same encoding.
    /// </summary>
    public static string? ResolveInterruptControllerOperation(long value) => value switch
    {
        0b000_1100_0001_000 => "cddis",
        0b000_1100_0001_001 => "cden",
        0b000_1100_0001_010 => "cdpri",
        0b000_1100_0001_011 => "cdaff",
        0b000_1100_0001_100 => "cdpend",
        0b000_1100_0001_101 => "cdrcfg",
        0b000_1100_0001_111 => "cdeoi",
        0b000_1100_0010_000 => "cddi",
        0b000_1100_0010_001 => "cdhm",
        0b000_1100_0011_000 => "cdia",
        0b000_1100_0011_001 => "cdnmia",
        0b100_1100_0001_000 => "vddis",
        0b100_1100_0001_001 => "vden",
        0b100_1100_0001_010 => "vdpri",
        0b100_1100_0001_011 => "vdaff",
        0b100_1100_0001_100 => "vdpend",
        0b100_1100_0001_101 => "vdrcfg",
        0b100_1100_0010_000 => "vddi",
        0b100_1100_0010_001 => "vdhm",
        0b110_1100_0001_000 => "lddis",
        0b110_1100_0001_001 => "lden",
        0b110_1100_0001_010 => "ldpri",
        0b110_1100_0001_011 => "ldaff",
        0b110_1100_0001_100 => "ldpend",
        0b110_1100_0001_101 => "ldrcfg",
        0b110_1100_0010_000 => "lddi",
        0b110_1100_0010_001 => "ldhm",
        _ => null,
    };

    public static string? ResolveInterruptControllerBarrierOption(long value) => value switch
    {
        0b000_1100_0000_000 => "sys",
        0b000_1100_0000_001 => "ack",
        _ => null,
    };

    public static string? ResolvePredictionRestriction(long value) => value switch
    {
        0b011_0111_0011_100 or 0b011_0111_0011_101 or 0b011_0111_0011_110 or 0b011_0111_0011_111 => "rctx",
        _ => null,
    };

    public static string? ResolveBranchRecordOperation(long value) => value switch
    {
        0b001_0111_0010_100 => "iall",
        0b001_0111_0010_101 => "inj",
        _ => null,
    };

    public static string? ResolveControlRegister(long value) => value is >= 0 and <= 15 ? "c" + value : null;
}
