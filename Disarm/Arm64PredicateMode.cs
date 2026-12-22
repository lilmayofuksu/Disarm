namespace Disarm;

public enum Arm64PredicateMode : byte
{
    /// <summary>
    /// The register is used as is.
    /// </summary>
    None,
    /// <summary>
    /// Inactive elements are set to zero (/Z).
    /// </summary>
    Zeroing,
    /// <summary>
    /// Inactive elements keep their value (/M).
    /// </summary>
    Merging,
}
