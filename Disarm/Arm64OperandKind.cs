namespace Disarm;

public enum Arm64OperandKind
{
    /// <summary>
    /// There is no operand in this slot.
    /// </summary>
    None,
    /// <summary>
    /// The operand in this slot is a register.
    /// <br/>
    /// The OpXReg property is relevant in this scenario.
    /// </summary>
    Register,
    /// <summary>
    /// The operand in this slot is an element of a vector register (e.g. V6.D[1]).
    /// <br/>
    /// The OpXReg and OpXVectorElement properties are relevant in this scenario.
    /// </summary>
    VectorRegisterElement,
    /// <summary>
    /// The operand in this slot is a raw immediate value.
    /// <br/>
    /// The OpXImm property is relevant in this scenario.
    /// </summary>
    Immediate,
    /// <summary>
    /// The operand in this slot is an immediate value but it is intended to be added to the PC (<see cref="Arm64Instruction.Address"/>). Bear in mind the immediate can be negative
    /// <br/>
    /// The OpXImm property is relevant in this scenario.
    /// </summary>
    ImmediatePcRelative,
    /// <summary>
    /// The operand in this slot is a floating-point immediate value.
    /// <br/>
    /// The OpXFpImm property is relevant in this scenario.
    /// </summary>
    FloatingPointImmediate,
    /// <summary>
    /// The operand in this slot is a memory operand. Use the <see cref="Arm64Instruction.MemBase"/>, <see cref="Arm64Instruction.MemOffset"/>, and <see cref="Arm64Instruction.MemIsPreIndexed"/> properties to access the operand.
    /// </summary>
    Memory,
    /// <summary>
    /// The operand in this slot is one or more registers (e.g. { V0.4S, V1.4S }).
    /// </summary>
    RegisterList,
    /// <summary>
    /// The operand in this slot is the same element of one or more registers (e.g. { V0.S, V1.S }[1]).
    /// </summary>
    IndexedRegisterList,
    /// <summary>
    /// The operand in this slot is an immediate that stands for something with a name of its own, such as a system register or a barrier option.
    /// <br/>
    /// See <see cref="Arm64Operand.NamedImmediateKind"/> and <see cref="Arm64Operand.ImmediateName"/>.
    /// </summary>
    NamedImmediate,
    /// <summary>
    /// The operand in this slot is an immediate that is added to the start of the 4KB page <see cref="Arm64Instruction.Address"/> is in. Only used by ADRP.
    /// </summary>
    ImmediatePageRelative,
    /// <summary>
    /// The operand in this slot is the memory that a register points to, in instructions that have more than one of those (e.g. [X0]! in CPYFP).
    /// </summary>
    RegisterIndirect,
    /// <summary>
    /// The operand in this slot is all of ZA, or one of its tiles.
    /// </summary>
    Tile,
    /// <summary>
    /// The operand in this slot is selected by a register and an offset: slices of ZA (e.g. ZA0H.S[W12, 1]) or a predicate element (e.g. P2.S[W12, 1]).
    /// </summary>
    Slice,
}
