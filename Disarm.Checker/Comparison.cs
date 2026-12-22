namespace Disarm.Checker;

internal enum DifferenceKind
{
    Missing,
    Wrong,
    Extra,
}

internal readonly record struct Example(uint Word, uint Address, string Expected, string Actual);

/// <summary>
/// The outcome of comparing chunks of encodings, grouped by mnemonic.
/// </summary>
internal sealed class Comparison
{
    private readonly int _exampleLimit;
    private readonly Dictionary<(DifferenceKind Kind, string Mnemonic), (long Count, List<Example> Examples)> _differences = new();

    public static bool RemapsAliases { get; set; } = true;

    public Comparison(int exampleLimit) => _exampleLimit = exampleLimit;

    public long ComparedCount { get; private set; }
    public long ValidCount { get; private set; }
    public long DifferenceCount { get; private set; }
    public long KnownDifferenceCount { get; private set; }

    public void Compare(uint[] words, string[] expectedTexts)
    {
        for (var i = 0; i < words.Length; i++)
        {
            var expected = expectedTexts[i];
            var address = (uint)i * 4;
            ComparedCount++;
            if (expected.Length != 0)
                ValidCount++;

            var actual = Disassemble(words[i], address);
            if (AreEqual(expected, actual))
                continue;

            if (KnownDifferences.Contains(words[i]))
            {
                KnownDifferenceCount++;
                continue;
            }

            var kind = expected.Length == 0 ? DifferenceKind.Extra : actual.Length == 0 ? DifferenceKind.Missing : DifferenceKind.Wrong;
            AddDifference(kind, GetMnemonic(expected.Length == 0 ? actual : expected), 1, new[] { new Example(words[i], address, expected, actual) });
        }
    }

    public void Merge(Comparison other)
    {
        ComparedCount += other.ComparedCount;
        ValidCount += other.ValidCount;
        KnownDifferenceCount += other.KnownDifferenceCount;
        foreach (var ((kind, mnemonic), (count, examples)) in other._differences)
            AddDifference(kind, mnemonic, count, examples);
    }

    public void Print()
    {
        foreach (var kind in new[] { DifferenceKind.Extra, DifferenceKind.Wrong, DifferenceKind.Missing })
        {
            var ofKind = _differences.Where(difference => difference.Key.Kind == kind).OrderByDescending(difference => difference.Value.Count).ToList();
            if (ofKind.Count == 0)
                continue;

            Console.WriteLine($"{kind}: {ofKind.Sum(difference => difference.Value.Count):N0} in {ofKind.Count} mnemonics");
            foreach (var ((_, mnemonic), (count, examples)) in ofKind)
            {
                Console.WriteLine($"  {mnemonic} {count:N0}");
                foreach (var example in examples)
                    Console.WriteLine($"    {example.Word:x8} @{example.Address:x} llvm [{example.Expected}] disarm [{example.Actual}]");
            }
        }

        Console.WriteLine($"{ComparedCount:N0} compared, {ValidCount:N0} valid, {DifferenceCount:N0} differences, {KnownDifferenceCount:N0} known differences");
    }

    /// <summary>
    /// Returns Disarm's text, or an empty string for an encoding it doesn't decode.
    /// </summary>
    public static string Disassemble(uint word, uint address)
    {
        try
        {
            var instruction = Disassembler.DisassembleSingleInstruction(word, RemapsAliases);
            if (instruction.Mnemonic is Arm64Mnemonic.INVALID or Arm64Mnemonic.UNIMPLEMENTED)
                return "";

            instruction.Address = address;
            return instruction.ToAssemblyString();
        }
        catch (Arm64UndefinedInstructionException)
        {
            return "";
        }
        catch (Exception exception)
        {
            return $"threw {exception.GetType().Name}: {exception.Message}";
        }
    }

    public static bool AreEqual(string expected, string actual)
    {
        if (expected.Length == 0 || actual.Length == 0)
            return expected.Length == actual.Length;

        return AssemblyText.AreEquivalent(expected, actual);
    }

    private static string GetMnemonic(string text)
    {
        var end = text.AsSpan().IndexOfAny(' ', '\t');
        return end < 0 ? text : text[..end];
    }

    private void AddDifference(DifferenceKind kind, string mnemonic, long count, IEnumerable<Example> examples)
    {
        DifferenceCount += count;
        if (!_differences.TryGetValue((kind, mnemonic), out var known))
            known = (0, new());

        foreach (var example in examples)
        {
            if (known.Examples.Count < _exampleLimit)
                known.Examples.Add(example);
        }

        _differences[(kind, mnemonic)] = (known.Count + count, known.Examples);
    }
}
