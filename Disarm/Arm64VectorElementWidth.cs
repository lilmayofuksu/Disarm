namespace Disarm;

public enum Arm64VectorElementWidth
{
    B, //Byte
    H, //Half
    S, //Single
    D, //Double
    Q, //Quad
    None, //There is no element, or its index doesn't count elements of a single size
}