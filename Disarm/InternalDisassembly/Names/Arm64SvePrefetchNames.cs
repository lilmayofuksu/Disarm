namespace Disarm.InternalDisassembly;

internal static class Arm64SvePrefetchNames
{
    /// <summary>
    /// The operation is 4 bits: a store instead of a load, the cache level, and whether the data is only used once (streaming).
    /// </summary>
    public static string? ResolvePrefetchOperation(long value) => value switch
    {
        0 => "pldl1keep",
        1 => "pldl1strm",
        2 => "pldl2keep",
        3 => "pldl2strm",
        4 => "pldl3keep",
        5 => "pldl3strm",
        8 => "pstl1keep",
        9 => "pstl1strm",
        10 => "pstl2keep",
        11 => "pstl2strm",
        12 => "pstl3keep",
        13 => "pstl3strm",
        _ => null,
    };
}
