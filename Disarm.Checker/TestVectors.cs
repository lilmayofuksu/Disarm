using System.Collections.Concurrent;

namespace Disarm.Checker;

/// <summary>
/// Picks encodings for the unit tests: one for every distinct form of an instruction.
/// </summary>
internal sealed class TestVectors
{
    private readonly ConcurrentDictionary<string, string> _lines = new();

    public void Add(uint[] words, string[] texts)
    {
        for (var i = 0; i < words.Length; i++)
        {
            if (texts[i].Length == 0 || KnownDifferences.Contains(words[i]))
                continue;

            var form = GetForm(texts[i]);
            if (!_lines.ContainsKey(form))
                _lines.TryAdd(form, $"{words[i]:x8} {i * 4:x} {texts[i].Replace('\t', ' ')}");
        }
    }

    public void Save(string path)
    {
        File.WriteAllLines(path, _lines.OrderBy(line => line.Key, StringComparer.Ordinal).Select(line => line.Value));
        Console.WriteLine($"{_lines.Count:N0} test vectors written to {path}");
    }

    private static string GetForm(string text)
    {
        var operandsStart = text.IndexOf('\t');
        if (operandsStart < 0)
            return text;

        var form = new System.Text.StringBuilder(text, 0, operandsStart, text.Length);
        for (var i = operandsStart; i < text.Length; i++)
        {
            var isInArrangement = text[i - 1] == '.';
            if (!char.IsAsciiDigit(text[i]) || isInArrangement)
            {
                form.Append(text[i]);
                continue;
            }

            while (i + 1 < text.Length && (char.IsAsciiHexDigit(text[i + 1]) || text[i + 1] is 'x' or '.'))
                i++;
            form.Append('0');
        }

        return form.ToString();
    }
}
