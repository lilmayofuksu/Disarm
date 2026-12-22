using System.Text;
using Disarm.InternalDisassembly;

namespace Disarm;

/// <summary>
/// A set of whole registers: X0 to X30, SP, V0 to V31, P0 to P15, FFR, ZA, ZT0 and the condition flags (<see cref="Arm64Register.NZCV"/>).
/// <br/>
/// A register that is a part or another name of one of these stands for all of it: W3 for X3, S1 and Z1 for V1, WSP for SP and PN9 for P9.
/// XZR and WZR are never in a set.
/// </summary>
public readonly record struct Arm64RegisterSet
{
    private const int StackPointerIndex = 31;
    private const int FirstVectorIndex = 32;
    private const int FirstPredicateIndex = 64;
    private const int FirstFaultIndex = 80;
    private const int MatrixIndex = 81;
    private const int LookupTableIndex = 82;
    private const int FlagsIndex = 83;
    private const int IndexCount = 84;

    //X0 to X30, SP and V0 to V31
    private readonly ulong _low;

    //P0 to P15, FFR, ZA, ZT0 and NZCV
    private readonly uint _high;

    private Arm64RegisterSet(ulong low, uint high)
    {
        _low = low;
        _high = high;
    }

    public static Arm64RegisterSet Empty => default;

    public bool IsEmpty => _low == 0 && _high == 0;

    public int Count => CountBits(_low) + CountBits(_high);

    /// <summary>
    /// Whether the set has the register that <paramref name="register"/> is, or is a part of.
    /// </summary>
    public bool Contains(Arm64Register register)
    {
        var index = GetIndex(register);
        return index >= 0 && ContainsIndex(index);
    }

    /// <summary>
    /// This set and the register that <paramref name="register"/> is, or is a part of. Nothing is added for XZR, WZR and INVALID.
    /// </summary>
    public Arm64RegisterSet With(Arm64Register register)
    {
        var index = GetIndex(register);
        return index < 0 ? this : WithIndex(index);
    }

    public Arm64RegisterSet Union(Arm64RegisterSet other) => new(_low | other._low, _high | other._high);

    public Arm64RegisterSet Intersect(Arm64RegisterSet other) => new(_low & other._low, _high & other._high);

    /// <summary>
    /// The registers in this set that aren't in <paramref name="other"/>.
    /// </summary>
    public Arm64RegisterSet Except(Arm64RegisterSet other) => new(_low & ~other._low, _high & ~other._high);

    public Enumerator GetEnumerator() => new(this);

    public override string ToString()
    {
        var text = new StringBuilder("{");
        foreach (var register in this)
            text.Append(text.Length == 1 ? " " : ", ").Append(register);

        return text.Append(" }").ToString();
    }

    /// <summary>
    /// This set and <paramref name="count"/> registers of the same kind, which wrap around after the last one.
    /// </summary>
    internal Arm64RegisterSet WithList(Arm64Register first, int count, int stride)
    {
        var firstIndex = GetIndex(first);
        if (firstIndex < 0)
            return this;

        var lastNumber = firstIndex < FirstPredicateIndex ? 31 : 15;
        var set = this;
        for (var i = 0; i < count; i++)
            set = set.WithIndex((firstIndex & ~lastNumber) | ((firstIndex + i * stride) & lastNumber));

        return set;
    }

    private Arm64RegisterSet WithIndex(int index) => index < FirstPredicateIndex
        ? new(_low | (1UL << index), _high)
        : new(_low, _high | (1U << (index - FirstPredicateIndex)));

    private bool ContainsIndex(int index) => index < FirstPredicateIndex
        ? ((_low >> index) & 1) != 0
        : ((_high >> (index - FirstPredicateIndex)) & 1) != 0;

    private static int GetIndex(Arm64Register register) => register switch
    {
        >= Arm64Register.W0 and <= Arm64Register.W30 => register - Arm64Register.W0,
        >= Arm64Register.X0 and <= Arm64Register.X30 => register - Arm64Register.X0,
        Arm64Register.WSP or Arm64Register.SP => StackPointerIndex,
        >= Arm64Register.V0 and <= Arm64Register.V31 => FirstVectorIndex + (register - Arm64Register.V0),
        >= Arm64Register.D0 and <= Arm64Register.D31 => FirstVectorIndex + (register - Arm64Register.D0),
        >= Arm64Register.S0 and <= Arm64Register.S31 => FirstVectorIndex + (register - Arm64Register.S0),
        >= Arm64Register.H0 and <= Arm64Register.H31 => FirstVectorIndex + (register - Arm64Register.H0),
        >= Arm64Register.B0 and <= Arm64Register.B31 => FirstVectorIndex + (register - Arm64Register.B0),
        >= Arm64Register.Z0 and <= Arm64Register.Z31 => FirstVectorIndex + (register - Arm64Register.Z0),
        >= Arm64Register.P0 and <= Arm64Register.P15 => FirstPredicateIndex + (register - Arm64Register.P0),
        >= Arm64Register.PN0 and <= Arm64Register.PN15 => FirstPredicateIndex + (register - Arm64Register.PN0),
        Arm64Register.FFR => FirstFaultIndex,
        Arm64Register.ZA => MatrixIndex,
        Arm64Register.ZT0 => LookupTableIndex,
        Arm64Register.NZCV => FlagsIndex,
        _ => -1,
    };

    private static Arm64Register GetRegister(int index) => index switch
    {
        < StackPointerIndex => Arm64Register.X0 + index,
        StackPointerIndex => Arm64Register.SP,
        < FirstPredicateIndex => Arm64Register.V0 + (index - FirstVectorIndex),
        < FirstFaultIndex => Arm64Register.P0 + (index - FirstPredicateIndex),
        FirstFaultIndex => Arm64Register.FFR,
        MatrixIndex => Arm64Register.ZA,
        LookupTableIndex => Arm64Register.ZT0,
        _ => Arm64Register.NZCV,
    };

    private static int CountBits(ulong value)
    {
        var count = 0;
        for (; value != 0; value &= value - 1)
            count++;

        return count;
    }

    /// <summary>
    /// Goes through the registers in the order X0 to X30, SP, V0 to V31, P0 to P15, FFR, ZA, ZT0, NZCV.
    /// </summary>
    public struct Enumerator
    {
        private readonly Arm64RegisterSet _set;
        private int _index;

        internal Enumerator(Arm64RegisterSet set)
        {
            _set = set;
            _index = -1;
        }

        public readonly Arm64Register Current => GetRegister(_index);

        public bool MoveNext()
        {
            while (++_index < IndexCount)
            {
                if (_set.ContainsIndex(_index))
                    return true;
            }

            return false;
        }
    }
}
