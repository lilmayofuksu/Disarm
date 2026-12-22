using System.Globalization;

namespace Disarm.Checker;

/// <summary>
/// Encodings where Disarm is meant to differ from LLVM, one per line in KnownDifferences/*.txt: mask, value, reason.
/// </summary>
internal static class KnownDifferences
{
    private static readonly EncodingPattern[] Patterns = Load();

    public static bool Contains(uint word)
    {
        foreach (var pattern in Patterns)
        {
            if (pattern.Contains(word))
                return true;
        }

        return false;
    }

    private static EncodingPattern[] Load()
    {
        var directory = Path.Combine(AppContext.BaseDirectory, "KnownDifferences");
        if (!Directory.Exists(directory))
            return Array.Empty<EncodingPattern>();

        return Directory.GetFiles(directory, "*.txt")
            .SelectMany(File.ReadLines)
            .Where(line => line.StartsWith("0x"))
            .Select(line => line.Split(' ', 3))
            .Select(parts => new EncodingPattern(ParseWord(parts[0]), ParseWord(parts[1])))
            .ToArray();
    }

    private static uint ParseWord(string text) => uint.Parse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
}
