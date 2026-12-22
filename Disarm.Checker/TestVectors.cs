using System.Collections.Concurrent;
using System.Text;

namespace Disarm.Checker;

/// <summary>
/// Picks encodings for the unit tests: one for every distinct form of an instruction.
/// </summary>
internal sealed class TestVectors
{
    private readonly ConcurrentDictionary<string, (uint Rank, string Line)> _vectors = new();

    public void Add(uint[] words, string[] texts)
    {
        for (var i = 0; i < words.Length; i++)
        {
            if (texts[i].Length == 0 || KnownDifferences.Contains(words[i]))
                continue;

            var form = GetForm(texts[i]);
            var rank = GetRank(words[i]);
            if (_vectors.TryGetValue(form, out var known) && known.Rank >= rank)
                continue;

            var line = $"{words[i]:x8} {i * 4:x} {texts[i].Replace('\t', ' ')}";
            _vectors.AddOrUpdate(form, (rank, line), (_, current) => current.Rank >= rank ? current : (rank, line));
        }
    }

    public void Save(string path)
    {
        File.WriteAllLines(path, _vectors.OrderBy(vector => vector.Key, StringComparer.Ordinal).Select(vector => vector.Value.Line));
        Console.WriteLine($"{_vectors.Count:N0} test vectors written to {path}");
    }

    /// <summary>
    /// Scatters the encodings, so that the one with the highest rank has registers and immediates of all kinds rather than mostly zeros.
    /// </summary>
    private static uint GetRank(uint word)
    {
        word = (word ^ word >> 16) * 0x45D9F3B;
        word = (word ^ word >> 16) * 0x45D9F3B;
        return word ^ word >> 16;
    }

    /// <summary>
    /// Replaces the numbers of registers and immediates, but not the ones in arrangements such as .16b.
    /// </summary>
    private static string GetForm(string text)
    {
        var operandsStart = text.IndexOf('\t');
        if (operandsStart < 0)
            return text;

        var form = new StringBuilder(text, 0, operandsStart, text.Length);
        for (var i = operandsStart; i < text.Length; i++)
        {
            if (!char.IsAsciiDigit(text[i]))
            {
                form.Append(text[i]);
                continue;
            }

            var end = FindNumberEnd(text, i);
            if (text[i - 1] == '.')
                form.Append(text, i, end - i);
            else
                form.Append('0');
            i = end - 1;
        }

        return form.ToString();
    }

    private static int FindNumberEnd(string text, int start)
    {
        var end = start;
        if (string.CompareOrdinal(text, start, "0x", 0, 2) == 0)
        {
            end += 2;
            while (end < text.Length && char.IsAsciiHexDigit(text[end]))
                end++;
            return end;
        }

        while (end < text.Length && (char.IsAsciiDigit(text[end]) || text[end] == '.' && end + 1 < text.Length && char.IsAsciiDigit(text[end + 1]) && text[start - 1] == '#'))
            end++;
        return end;
    }
}
