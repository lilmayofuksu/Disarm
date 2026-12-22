namespace Disarm.InternalDisassembly;

internal static class Arm64SmeOperandNames
{
    public static string? ResolveStreamingModeControl(long value) => value switch
    {
        0b01 => "sm",
        0b10 => "za",
        _ => null,
    };

    /// <summary>
    /// The list of tiles in ZERO, where each bit of the mask stands for a doubleword tile.
    /// </summary>
    public static string? ResolveTileMask(long value) => value is >= 0 and < 256 ? TileMaskNames[value] : null;

    private static readonly string[] TileMaskNames = CreateTileMaskNames();

    private static string[] CreateTileMaskNames()
    {
        var names = new string[256];
        for (var mask = 0; mask < names.Length; mask++)
        {
            names[mask] = mask switch
            {
                0xFF => "{za}",
                0x55 => "{za0.h}",
                0xAA => "{za1.h}",
                //A word tile is made of the doubleword tiles with its number and with 4 more than that
                _ when mask >> 4 == (mask & 0xF) => CreateTileList(mask & 0xF, 's'),
                _ => CreateTileList(mask, 'd'),
            };
        }

        return names;
    }

    private static string CreateTileList(int mask, char elementSize)
    {
        var tiles = new List<string>();
        for (var tile = 0; mask >> tile != 0; tile++)
        {
            if ((mask >> tile & 1) != 0)
                tiles.Add($"za{tile}.{elementSize}");
        }

        return $"{{{string.Join(", ", tiles)}}}";
    }
}
