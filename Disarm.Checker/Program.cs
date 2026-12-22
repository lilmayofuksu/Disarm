using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Disarm.Checker;

CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

const string usage = """
    Compares Disarm with llvm-objdump, encoding by encoding.

    Disarm.Checker [groups...]          the groups to check, all of them by default
      --mask <hex> --value <hex>        check the encodings with these bits instead of a group
      --word <hex>                      print what both make of one encoding
      --all                             check every encoding (about 4 seconds per million and job, 4,295 million in total)
      --sample <n>                      check this many per pattern, in millions (default 2)
      --seed <n>                        the seed of the sample
      --jobs <n>                        how many to run at once (default 6)
      --show <n>                        how many examples to print per mnemonic (default 2)
      --no-aliases                      compare the architectural forms (SUBS XZR rather than CMP), though LLVM still prints a few aliases
      --names                           only list the mnemonics LLVM knows
      --vectors <file>                  only write test vectors, one for every form of an instruction
      --llvm <path>                     where llvm-objdump is, if not on the PATH
    """;

var groupNames = new List<string>();
uint? mask = null;
uint? value = null;
uint? word = null;
var sampleSize = 2L * EncodingSource.ChunkSize;
var seed = 1;
var jobs = 6;
var exampleLimit = 2;
var listsNames = false;
string? vectorsPath = null;

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--mask": mask = ParseHexadecimal(args[++i]); break;
        case "--value": value = ParseHexadecimal(args[++i]); break;
        case "--word": word = ParseHexadecimal(args[++i]); break;
        case "--all": sampleSize = long.MaxValue; break;
        case "--sample": sampleSize = long.Parse(args[++i], CultureInfo.InvariantCulture) * EncodingSource.ChunkSize; break;
        case "--seed": seed = int.Parse(args[++i], CultureInfo.InvariantCulture); break;
        case "--jobs": jobs = int.Parse(args[++i], CultureInfo.InvariantCulture); break;
        case "--show": exampleLimit = int.Parse(args[++i], CultureInfo.InvariantCulture); break;
        case "--no-aliases": LlvmDisassembler.PrintsAliases = Comparison.RemapsAliases = false; break;
        case "--names": listsNames = true; break;
        case "--vectors": vectorsPath = args[++i]; break;
        case "--llvm": LlvmDisassembler.ExecutablePath = args[++i]; break;
        case var name when EncodingGroups.All.Any(group => group.Name == name): groupNames.Add(name); break;
        default:
            Console.WriteLine($"Unknown argument {args[i]}\n\n{usage}\n\nGroups: {string.Join(", ", EncodingGroups.All.Select(group => group.Name))}");
            return 2;
    }
}

if (word is { } single)
{
    Console.WriteLine($"llvm   {LlvmDisassembler.Disassemble(new[] { single })[0]}\ndisarm {Comparison.Disassemble(single, 0)}");
    return 0;
}

IEnumerable<EncodingGroup> groups = mask is { } maskBits
    ? new[] { new EncodingGroup("custom", new[] { new EncodingPattern(maskBits, (value ?? 0) & maskBits) }, Array.Empty<EncodingPattern>()) }
    : EncodingGroups.All.Where(group => groupNames.Count == 0 || groupNames.Contains(group.Name));

var result = new Comparison(exampleLimit);
var names = new ConcurrentDictionary<string, bool>();
var vectors = new TestVectors();
var stopwatch = Stopwatch.StartNew();

Parallel.ForEach(
    Partitioner.Create(EncodingSource.CreateChunks(groups, sampleSize, seed), EnumerablePartitionerOptions.NoBuffering),
    new ParallelOptions { MaxDegreeOfParallelism = jobs },
    createWords =>
    {
        var words = createWords();
        if (words.Length == 0)
            return;

        var expected = LlvmDisassembler.Disassemble(words);
        if (listsNames)
        {
            foreach (var text in expected)
                names.TryAdd(text.Split('\t')[0], true);
            return;
        }

        if (vectorsPath != null)
        {
            vectors.Add(words, expected);
            return;
        }

        var comparison = new Comparison(exampleLimit);
        comparison.Compare(words, expected);
        lock (result)
            result.Merge(comparison);
    });

if (listsNames)
{
    Console.WriteLine(string.Join('\n', names.Keys.Where(name => name.Length != 0).Order(StringComparer.Ordinal)));
    return 0;
}

if (vectorsPath != null)
{
    vectors.Save(vectorsPath);
    return 0;
}

result.Print();
Console.WriteLine($"took {stopwatch.Elapsed.TotalSeconds:F0} s");
return result.DifferenceCount == 0 ? 0 : 1;

static uint ParseHexadecimal(string text) =>
    uint.Parse(text.StartsWith("0x") ? text.AsSpan(2) : text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
