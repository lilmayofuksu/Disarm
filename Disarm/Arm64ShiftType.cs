namespace Disarm;

public enum Arm64ShiftType
{
    LSL, // Logical shift left
    LSR, // Logical shift right
    ASR, // Arithmetic shift right
    ROR, // Rotate right
    
    NONE,
    
    MSL, // Shift left, filling with ones
    MUL, // Multiplied by the shift amount rather than shifted
}