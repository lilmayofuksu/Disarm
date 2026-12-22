namespace Disarm.InternalDisassembly;

/// <summary>
/// The preferred forms of loads and stores of general and scalar registers.
/// </summary>
internal static class Arm64LoadStoreAliases
{
    private const uint MnemonicsPerOperation = 6;

    //By operation, then by size, without and with release semantics
    private static readonly Arm64Mnemonic[] AtomicStoreMnemonics =
    {
        Arm64Mnemonic.STADDB, Arm64Mnemonic.STADDLB, Arm64Mnemonic.STADDH, Arm64Mnemonic.STADDLH, Arm64Mnemonic.STADD, Arm64Mnemonic.STADDL,
        Arm64Mnemonic.STCLRB, Arm64Mnemonic.STCLRLB, Arm64Mnemonic.STCLRH, Arm64Mnemonic.STCLRLH, Arm64Mnemonic.STCLR, Arm64Mnemonic.STCLRL,
        Arm64Mnemonic.STEORB, Arm64Mnemonic.STEORLB, Arm64Mnemonic.STEORH, Arm64Mnemonic.STEORLH, Arm64Mnemonic.STEOR, Arm64Mnemonic.STEORL,
        Arm64Mnemonic.STSETB, Arm64Mnemonic.STSETLB, Arm64Mnemonic.STSETH, Arm64Mnemonic.STSETLH, Arm64Mnemonic.STSET, Arm64Mnemonic.STSETL,
        Arm64Mnemonic.STSMAXB, Arm64Mnemonic.STSMAXLB, Arm64Mnemonic.STSMAXH, Arm64Mnemonic.STSMAXLH, Arm64Mnemonic.STSMAX, Arm64Mnemonic.STSMAXL,
        Arm64Mnemonic.STSMINB, Arm64Mnemonic.STSMINLB, Arm64Mnemonic.STSMINH, Arm64Mnemonic.STSMINLH, Arm64Mnemonic.STSMIN, Arm64Mnemonic.STSMINL,
        Arm64Mnemonic.STUMAXB, Arm64Mnemonic.STUMAXLB, Arm64Mnemonic.STUMAXH, Arm64Mnemonic.STUMAXLH, Arm64Mnemonic.STUMAX, Arm64Mnemonic.STUMAXL,
        Arm64Mnemonic.STUMINB, Arm64Mnemonic.STUMINLB, Arm64Mnemonic.STUMINH, Arm64Mnemonic.STUMINLH, Arm64Mnemonic.STUMIN, Arm64Mnemonic.STUMINL,
    };

    //By operation, without and with release semantics. There is none for an exclusive or.
    private static readonly Arm64Mnemonic[] UnprivilegedAtomicStoreMnemonics =
    {
        Arm64Mnemonic.STTADD, Arm64Mnemonic.STTADDL,
        Arm64Mnemonic.STTCLR, Arm64Mnemonic.STTCLRL,
        Arm64Mnemonic.INVALID, Arm64Mnemonic.INVALID,
        Arm64Mnemonic.STTSET, Arm64Mnemonic.STTSETL,
    };

    public static void RemapAlias(ref Arm64Instruction instruction, uint encoding)
    {
        //An atomic operation without acquire semantics that discards the old value (Rt is the zero register) is a store
        var isAtomicStore = (encoding & 0x3FA08C1F) == 0x3820001F;
        var isUnprivilegedAtomicStore = (encoding & 0xBFA08C1F) == 0x1920041F;
        if (!isAtomicStore && !isUnprivilegedAtomicStore)
            return;

        var operation = encoding.GetBits(12, 3);
        var isRelease = encoding.GetBits(22, 1);
        var size = Math.Min(encoding.GetBits(30, 2), 2);
        instruction.Mnemonic = isAtomicStore
            ? AtomicStoreMnemonics[operation * MnemonicsPerOperation + size * 2 + isRelease]
            : UnprivilegedAtomicStoreMnemonics[operation * 2 + isRelease];
        instruction.Op1 = instruction.Op2;
        instruction.Op2 = default;
    }
}
