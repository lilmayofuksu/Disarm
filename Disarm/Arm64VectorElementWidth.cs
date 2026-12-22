namespace Disarm;

public enum Arm64VectorElementWidth
{
    B, //Byte
    H, //Half
    S, //Single
    D, //Double
    Q, //Quad
    None, //The arrangement of the operand tells the size, or there is none
}