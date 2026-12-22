using System.Buffers.Binary;
using System.Diagnostics;

namespace Disarm.Checker;

/// <summary>
/// Disassembles words with llvm-objdump, by wrapping them in an ELF object that has nothing but a .text section.
/// </summary>
internal static class LlvmDisassembler
{
    private const int ElfHeaderSize = 64;
    private const int SectionHeaderSize = 64;

    public static string ExecutablePath { get; set; } = "llvm-objdump";
    public static bool PrintsAliases { get; set; } = true;

    /// <summary>
    /// Returns the text of each word, at the address of its index times 4.
    /// </summary>
    public static string[] Disassemble(uint[] words)
    {
        var path = Path.Combine(Path.GetTempPath(), $"disarm-checker-{Guid.NewGuid():N}.o");
        File.WriteAllBytes(path, CreateObjectFile(words));

        try
        {
            var start = new ProcessStartInfo(ExecutablePath) { RedirectStandardOutput = true, UseShellExecute = false };
            foreach (var argument in new[] { "-d", "-z", "--mattr=+all,+v9.4a,+sve2p1,+d128", "--no-show-raw-insn", "--no-leading-addr", path })
                start.ArgumentList.Add(argument);
            if (!PrintsAliases)
                start.ArgumentList.Add("--disassembler-options=no-aliases");

            using var process = Process.Start(start)!;
            var texts = ReadInstructions(process.StandardOutput, words.Length);
            process.WaitForExit();
            if (process.ExitCode != 0)
                throw new($"llvm-objdump exited with {process.ExitCode}");
            return texts;
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string[] ReadInstructions(StreamReader output, int count)
    {
        while (output.ReadLine() is { } line)
        {
            if (line.StartsWith("<.text>:"))
                break;
        }

        var texts = new string[count];
        for (var i = 0; i < count; i++)
            texts[i] = CleanUp(output.ReadLine() ?? throw new($"llvm-objdump printed {i} instructions out of {count}"));

        output.ReadToEnd();
        return texts;
    }

    private static string CleanUp(string line)
    {
        var start = 0;
        while (start < line.Length && char.IsWhiteSpace(line[start]))
            start++;

        if (string.CompareOrdinal(line, start, "<unknown>", 0, 9) == 0)
            return "";

        var end = line.Length;
        var comment = line.IndexOf("//", start, StringComparison.Ordinal);
        if (comment >= 0)
            end = comment;
        var symbol = line.IndexOf('<', start);
        if (symbol >= 0 && symbol < end)
            end = symbol;
        while (end > start && char.IsWhiteSpace(line[end - 1]))
            end--;

        return line[start..end];
    }

    private static byte[] CreateObjectFile(uint[] words)
    {
        var names = "\0.text\0.shstrtab\0"u8;
        var namesOffset = ElfHeaderSize + words.Length * 4;
        var sectionsOffset = (namesOffset + names.Length + 7) & ~7;
        var file = new byte[sectionsOffset + 3 * SectionHeaderSize];
        var span = file.AsSpan();

        "\u007fELF\u0002\u0001\u0001"u8.CopyTo(span);
        BinaryPrimitives.WriteUInt16LittleEndian(span[16..], 1);
        BinaryPrimitives.WriteUInt16LittleEndian(span[18..], 183);
        BinaryPrimitives.WriteUInt32LittleEndian(span[20..], 1);
        BinaryPrimitives.WriteUInt64LittleEndian(span[40..], (ulong)sectionsOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(span[52..], ElfHeaderSize);
        BinaryPrimitives.WriteUInt16LittleEndian(span[58..], SectionHeaderSize);
        BinaryPrimitives.WriteUInt16LittleEndian(span[60..], 3);
        BinaryPrimitives.WriteUInt16LittleEndian(span[62..], 2);

        for (var i = 0; i < words.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(span[(ElfHeaderSize + i * 4)..], words[i]);
        names.CopyTo(span[namesOffset..]);

        WriteSectionHeader(span[(sectionsOffset + SectionHeaderSize)..], 1, 1, 6, ElfHeaderSize, words.Length * 4, 4);
        WriteSectionHeader(span[(sectionsOffset + 2 * SectionHeaderSize)..], 7, 3, 0, namesOffset, names.Length, 1);
        return file;
    }

    private static void WriteSectionHeader(Span<byte> header, uint name, uint type, ulong flags, int offset, int size, ulong alignment)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(header, name);
        BinaryPrimitives.WriteUInt32LittleEndian(header[4..], type);
        BinaryPrimitives.WriteUInt64LittleEndian(header[8..], flags);
        BinaryPrimitives.WriteUInt64LittleEndian(header[24..], (ulong)offset);
        BinaryPrimitives.WriteUInt64LittleEndian(header[32..], (ulong)size);
        BinaryPrimitives.WriteUInt64LittleEndian(header[48..], alignment);
    }
}
