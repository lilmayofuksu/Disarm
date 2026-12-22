using System.Globalization;
using Disarm.Checker;

namespace Disarm.Tests;

/// <summary>
/// Checks one encoding of every form of an instruction against the text LLVM gives it. The files are written by Disarm.Checker --vectors.
/// </summary>
public class VectorTests
{
    private const int ReportedFailureLimit = 20;

    public static IEnumerable<object[]> VectorFiles =>
        Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Vectors"), "*.txt").Select(path => new object[] { Path.GetFileNameWithoutExtension(path) });

    [Theory]
    [MemberData(nameof(VectorFiles))]
    public void MatchesLlvm(string group)
    {
        var failures = new List<string>();
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Vectors", group + ".txt")))
        {
            var parts = line.Split(' ', 3);
            var instruction = Disassembler.DisassembleSingleInstruction(ParseHexadecimal(parts[0]));
            instruction.Address = ParseHexadecimal(parts[1]);

            var actual = instruction.ToAssemblyString();
            if (!AssemblyText.AreEquivalent(parts[2], actual))
                failures.Add($"{parts[0]}: expected {parts[2]}, got {actual}");
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failed:\n{string.Join('\n', failures.Take(ReportedFailureLimit))}");
    }

    private static uint ParseHexadecimal(string text) => uint.Parse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
}
