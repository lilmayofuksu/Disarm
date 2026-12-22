namespace Disarm;

public enum Arm64ArrangementSpecifier
{
    None,
    OneD,
    TwoD,
    TwoH,
    FourH,
    FourS,
    TwoS,
    EightH,
    EightB,
    SixteenB,
    OneQ,
    FourB, //Only as the elements a dot product takes at a time
    TwoB,
    B, //Scalable from here on, the number of elements depends on the vector length
    H,
    S,
    D,
    Q,
}
