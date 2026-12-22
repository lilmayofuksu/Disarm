namespace Disarm;

public enum Arm64VectorElementWidth
{
    B, //Byte
    H, //Half
    S, //Single
    D, //Double
    Q, //Quad
    None, //The operand has no elements, or they have no fixed size
}