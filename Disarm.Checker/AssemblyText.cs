using System.Globalization;

namespace Disarm.Checker;

/// <summary>
/// Compares assembly by what it says: spacing, letter case, the # in front of immediates and the base of numbers don't matter.
/// </summary>
internal static class AssemblyText
{
    public static bool AreEquivalent(ReadOnlySpan<char> left, ReadOnlySpan<char> right)
    {
        while (true)
        {
            SkipIgnored(ref left);
            SkipIgnored(ref right);
            if (left.IsEmpty || right.IsEmpty)
                return left.IsEmpty && right.IsEmpty;

            if (StartsNumber(left))
            {
                if (!StartsNumber(right) || !HaveSameValue(TakeNumber(ref left), TakeNumber(ref right)))
                    return false;
                continue;
            }

            if (char.IsAsciiLetter(left[0]))
            {
                if (!TakeName(ref left).Equals(TakeName(ref right), StringComparison.OrdinalIgnoreCase))
                    return false;
                continue;
            }

            if (left[0] != right[0])
                return false;
            left = left[1..];
            right = right[1..];
        }
    }

    private static void SkipIgnored(ref ReadOnlySpan<char> text)
    {
        while (!text.IsEmpty && text[0] is ' ' or '\t' or '#')
            text = text[1..];
    }

    private static bool StartsNumber(ReadOnlySpan<char> text) =>
        char.IsAsciiDigit(text[0]) || text[0] == '-' && text.Length > 1 && char.IsAsciiDigit(text[1]);

    private static ReadOnlySpan<char> TakeNumber(ref ReadOnlySpan<char> text)
    {
        var length = 1;
        while (length < text.Length && (char.IsAsciiLetterOrDigit(text[length]) || text[length] == '.' || text[length] is '-' or '+' && text[length - 1] is 'e' or 'E' && !IsHexadecimal(text)))
            length++;
        return Take(ref text, length);
    }

    private static ReadOnlySpan<char> TakeName(ref ReadOnlySpan<char> text)
    {
        var length = 0;
        while (length < text.Length && (char.IsAsciiLetterOrDigit(text[length]) || text[length] is '_' or '.' or '/'))
            length++;
        return Take(ref text, length);
    }

    private static ReadOnlySpan<char> Take(ref ReadOnlySpan<char> text, int length)
    {
        var taken = text[..length];
        text = text[length..];
        return taken;
    }

    private static bool IsHexadecimal(ReadOnlySpan<char> number) => number.StartsWith("0x") || number.StartsWith("-0x");

    private static bool HaveSameValue(ReadOnlySpan<char> left, ReadOnlySpan<char> right)
    {
        if (left.SequenceEqual(right))
            return true;

        if (TryParseInteger(left, out var leftInteger) && TryParseInteger(right, out var rightInteger))
            return leftInteger == rightInteger;

        if (IsHexadecimal(left) || IsHexadecimal(right))
            return false;

        return double.TryParse(left, NumberStyles.Float, CultureInfo.InvariantCulture, out var leftDouble)
            && double.TryParse(right, NumberStyles.Float, CultureInfo.InvariantCulture, out var rightDouble)
            && leftDouble.Equals(rightDouble);
    }

    private static bool TryParseInteger(ReadOnlySpan<char> text, out ulong value)
    {
        var isNegative = text[0] == '-';
        if (isNegative)
            text = text[1..];

        var parsed = text.StartsWith("0x")
            ? ulong.TryParse(text[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value)
            : ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        if (isNegative)
            value = 0 - value;
        return parsed;
    }
}
