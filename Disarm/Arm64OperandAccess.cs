namespace Disarm;

/// <summary>
/// What an instruction does with an operand. An operand that is updated is both read and written.
/// </summary>
[Flags]
public enum Arm64OperandAccess : byte
{
    None = 0,
    Read = 1,
    Write = 2,
}
