namespace Disarm;

public enum Arm64VectorElementWidth
{
    B, //Byte
    H, //Half
    S, //Single
    D, //Double
    Q, //Quad
    None, //The operand has no elements, or they have no fixed size
    Vector, //As long as a scalable vector, so the index is multiplied by the vector length (e.g. ZT0[1, MUL VL])
}