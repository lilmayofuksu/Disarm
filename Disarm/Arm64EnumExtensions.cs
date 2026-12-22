using Disarm.InternalDisassembly;

namespace Disarm;

public static class Arm64EnumExtensions
{
    public static bool IsSp(this Arm64Register register) => register is Arm64Register.SP or Arm64Register.WSP;
    public static bool IsZr(this Arm64Register register) => register is Arm64Register.XZR or Arm64Register.WZR;

    public static Arm64ConditionCode Invert(this Arm64ConditionCode conditionCode) => conditionCode switch
    {
        Arm64ConditionCode.EQ => Arm64ConditionCode.NE,
        Arm64ConditionCode.NE => Arm64ConditionCode.EQ,
        Arm64ConditionCode.CS => Arm64ConditionCode.CC,
        Arm64ConditionCode.CC => Arm64ConditionCode.CS,
        Arm64ConditionCode.MI => Arm64ConditionCode.PL,
        Arm64ConditionCode.PL => Arm64ConditionCode.MI,
        Arm64ConditionCode.VS => Arm64ConditionCode.VC,
        Arm64ConditionCode.VC => Arm64ConditionCode.VS,
        Arm64ConditionCode.HI => Arm64ConditionCode.LS,
        Arm64ConditionCode.LS => Arm64ConditionCode.HI,
        Arm64ConditionCode.GE => Arm64ConditionCode.LT,
        Arm64ConditionCode.LT => Arm64ConditionCode.GE,
        Arm64ConditionCode.GT => Arm64ConditionCode.LE,
        Arm64ConditionCode.LE => Arm64ConditionCode.GT,
        _ => conditionCode
    };

    public static string ToDisassemblyString(this Arm64ArrangementSpecifier specifier) => specifier switch
    {
        Arm64ArrangementSpecifier.OneD => "1d",
        Arm64ArrangementSpecifier.TwoD => "2d",
        Arm64ArrangementSpecifier.TwoH => "2h",
        Arm64ArrangementSpecifier.FourH => "4h",
        Arm64ArrangementSpecifier.FourS => "4s",
        Arm64ArrangementSpecifier.TwoS => "2s",
        Arm64ArrangementSpecifier.EightH => "8h",
        Arm64ArrangementSpecifier.EightB => "8b",
        Arm64ArrangementSpecifier.SixteenB => "16b",
        Arm64ArrangementSpecifier.OneQ => "1q",
        Arm64ArrangementSpecifier.FourB => "4b",
        Arm64ArrangementSpecifier.TwoB => "2b",
        Arm64ArrangementSpecifier.B => "b",
        Arm64ArrangementSpecifier.H => "h",
        Arm64ArrangementSpecifier.S => "s",
        Arm64ArrangementSpecifier.D => "d",
        Arm64ArrangementSpecifier.Q => "q",
        _ => throw new ArgumentOutOfRangeException(nameof(specifier), specifier, null)
    };
}
