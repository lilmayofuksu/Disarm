namespace Disarm;

/// <summary>
/// The sets of architectural names an immediate can be taken from.
/// </summary>
public enum Arm64NamedImmediateKind : byte
{
    None,
    /// <summary>MRS</summary>
    ReadableSystemRegister,
    /// <summary>MSR (register)</summary>
    WritableSystemRegister,
    /// <summary>MSR (immediate)</summary>
    ProcessStateField,
    /// <summary>SMSTART and SMSTOP</summary>
    StreamingModeControl,
    /// <summary>DMB and DSB</summary>
    BarrierOption,
    /// <summary>DSB with the nXS qualifier</summary>
    BarrierOptionNxs,
    /// <summary>ISB</summary>
    InstructionBarrierOption,
    /// <summary>TSB and PSB</summary>
    TraceBarrierOption,
    /// <summary>GCSB</summary>
    GuardedControlStackBarrierOption,
    /// <summary>STSHH and SHUH</summary>
    SharedMemoryHintOption,
    /// <summary>BTI</summary>
    BranchTargetKind,
    /// <summary>AT</summary>
    AddressTranslation,
    /// <summary>DC</summary>
    DataCacheOperation,
    /// <summary>IC</summary>
    InstructionCacheOperation,
    /// <summary>TLBI and TLBIP</summary>
    TlbInvalidation,
    /// <summary>PLBI</summary>
    PermissionLookasideBufferInvalidation,
    /// <summary>GIC and GICR</summary>
    InterruptControllerOperation,
    /// <summary>GSB</summary>
    InterruptControllerBarrierOption,
    /// <summary>TCHANGEF, TCHANGEB, TENTER and TEXIT</summary>
    TIndexHint,
    /// <summary>CFP, CPP, COSP and DVP</summary>
    PredictionRestriction,
    /// <summary>BRB</summary>
    BranchRecordOperation,
    /// <summary>The Cn and Cm operands of SYS, SYSL and SYSP</summary>
    ControlRegister,
    /// <summary>PRFM and PRFUM</summary>
    PrefetchOperation,
    /// <summary>RPRFM</summary>
    RangePrefetchOperation,
    /// <summary>PRFB, PRFH, PRFW and PRFD</summary>
    SvePrefetchOperation,
    /// <summary>The number of elements in PTRUE, CNTB and the like</summary>
    SvePredicatePattern,
    /// <summary>VLx2 and VLx4</summary>
    VectorLengthMultiplier,
    /// <summary>The set of tiles in ZERO</summary>
    TileMask,
}
