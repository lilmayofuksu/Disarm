namespace Disarm.InternalDisassembly;

/// <summary>
/// Finds the names of <see cref="Arm64OperandKind.NamedImmediate"/> operands.
/// </summary>
internal static class Arm64OperandNames
{
    /// <summary>
    /// Returns the name, or null when the value has none and is written as a number.
    /// </summary>
    public static string? Resolve(Arm64NamedImmediateKind kind, long value) => kind switch
    {
        Arm64NamedImmediateKind.ReadableSystemRegister => Arm64SystemRegisterNameResolver.ResolveReadable(value),
        Arm64NamedImmediateKind.WritableSystemRegister => Arm64SystemRegisterNameResolver.ResolveWritable(value),
        Arm64NamedImmediateKind.ProcessStateField => Arm64SystemOperandNames.ResolveProcessStateField(value),
        Arm64NamedImmediateKind.StreamingModeControl => Arm64SmeOperandNames.ResolveStreamingModeControl(value),
        Arm64NamedImmediateKind.BarrierOption => Arm64SystemOperandNames.ResolveBarrierOption(value),
        Arm64NamedImmediateKind.BarrierOptionNxs => Arm64SystemOperandNames.ResolveBarrierOptionNxs(value),
        Arm64NamedImmediateKind.InstructionBarrierOption => Arm64SystemOperandNames.ResolveInstructionBarrierOption(value),
        Arm64NamedImmediateKind.TraceBarrierOption => Arm64SystemOperandNames.ResolveTraceBarrierOption(value),
        Arm64NamedImmediateKind.GuardedControlStackBarrierOption => Arm64SystemOperandNames.ResolveGuardedControlStackBarrierOption(value),
        Arm64NamedImmediateKind.SharedMemoryHintOption => Arm64SystemOperandNames.ResolveSharedMemoryHintOption(value),
        Arm64NamedImmediateKind.BranchTargetKind => Arm64SystemOperandNames.ResolveBranchTargetKind(value),
        Arm64NamedImmediateKind.AddressTranslation => Arm64SystemOperandNames.ResolveAddressTranslation(value),
        Arm64NamedImmediateKind.DataCacheOperation => Arm64SystemOperandNames.ResolveDataCacheOperation(value),
        Arm64NamedImmediateKind.InstructionCacheOperation => Arm64SystemOperandNames.ResolveInstructionCacheOperation(value),
        Arm64NamedImmediateKind.TlbInvalidation => Arm64SystemOperandNames.ResolveTlbInvalidation(value),
        Arm64NamedImmediateKind.PermissionLookasideBufferInvalidation => Arm64SystemOperandNames.ResolvePermissionLookasideBufferInvalidation(value),
        Arm64NamedImmediateKind.InterruptControllerOperation => Arm64SystemOperandNames.ResolveInterruptControllerOperation(value),
        Arm64NamedImmediateKind.InterruptControllerBarrierOption => Arm64SystemOperandNames.ResolveInterruptControllerBarrierOption(value),
        Arm64NamedImmediateKind.TIndexHint => Arm64SystemOperandNames.ResolveTIndexHint(value),
        Arm64NamedImmediateKind.PredictionRestriction => Arm64SystemOperandNames.ResolvePredictionRestriction(value),
        Arm64NamedImmediateKind.BranchRecordOperation => Arm64SystemOperandNames.ResolveBranchRecordOperation(value),
        Arm64NamedImmediateKind.ControlRegister => Arm64SystemOperandNames.ResolveControlRegister(value),
        Arm64NamedImmediateKind.PrefetchOperation => Arm64PrefetchNames.ResolvePrefetchOperation(value),
        Arm64NamedImmediateKind.RangePrefetchOperation => Arm64PrefetchNames.ResolveRangePrefetchOperation(value),
        Arm64NamedImmediateKind.SvePrefetchOperation => Arm64SvePrefetchNames.ResolvePrefetchOperation(value),
        Arm64NamedImmediateKind.SvePredicatePattern => Arm64SveOperandNames.ResolvePredicatePattern(value),
        Arm64NamedImmediateKind.VectorLengthMultiplier => Arm64SveOperandNames.ResolveVectorLengthMultiplier(value),
        Arm64NamedImmediateKind.TileMask => Arm64SmeOperandNames.ResolveTileMask(value),
        _ => null,
    };
}
