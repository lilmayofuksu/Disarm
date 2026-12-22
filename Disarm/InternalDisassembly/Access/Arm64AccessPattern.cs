namespace Disarm.InternalDisassembly;

/// <summary>
/// How an instruction uses its operands and memory. Operands that aren't mentioned are only read.
/// </summary>
internal enum Arm64AccessPattern : byte
{
    /// <summary>The first operand is the result, and memory is read. Nearly all instructions are like this.</summary>
    WritesFirst,
    /// <summary>The result is combined with the old value of the first operand, or replaces only a part of it.</summary>
    UpdatesFirst,
    /// <summary>The second operand is cleared while it's moved to the first.</summary>
    ClearsSecond,
    /// <summary>The first two operands are read from memory or a system register.</summary>
    WritesFirstTwo,
    /// <summary>There is no result, or only in the flags.</summary>
    ReadsAll,
    /// <summary>The address of a memory operand is the result, memory itself isn't accessed.</summary>
    ComputesAddress,
    /// <summary>A hint about memory that will be accessed.</summary>
    Prefetch,
    Store,
    /// <summary>The first operand is the status, the others are stored.</summary>
    StoreWithStatus,
    /// <summary>The second operand gets the old value from memory, which is combined with the first.</summary>
    AtomicLoad,
    /// <summary>Memory is combined with the first operand.</summary>
    AtomicStore,
    /// <summary>The first operand is compared with memory and gets its old value.</summary>
    CompareAndSwap,
    /// <summary>The first two operands are combined or compared with memory and get its old value.</summary>
    AtomicPair,
}
