namespace Disarm.InternalDisassembly;

internal static class Arm64PrefetchNames
{
    private static readonly string[] PrefetchOperations =
    {
        "pldl1keep", "pldl1strm", "pldl2keep", "pldl2strm", "pldl3keep", "pldl3strm", "pldslckeep", "pldslcstrm",
        "plil1keep", "plil1strm", "plil2keep", "plil2strm", "plil3keep", "plil3strm", "plislckeep", "plislcstrm",
        "pstl1keep", "pstl1strm", "pstl2keep", "pstl2strm", "pstl3keep", "pstl3strm", "pstslckeep", "pstslcstrm",
        "ir",
    };

    public static string? ResolvePrefetchOperation(long value) => value >= 0 && value < PrefetchOperations.Length ? PrefetchOperations[value] : null;

    public static string? ResolveRangePrefetchOperation(long value) => value switch
    {
        0b000000 => "pldkeep",
        0b000001 => "pstkeep",
        0b000100 => "pldstrm",
        0b000101 => "pststrm",
        _ => null,
    };
}
