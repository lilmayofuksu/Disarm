using System.Buffers.Binary;
using System.Collections;
using Disarm.InternalDisassembly;

namespace Disarm;

public static class Disassembler
{
    /// <param name="RemapAliases">True to map aliased encodings to their preferred disassembly as specified by ARM. You almost always want this.</param>
    /// <param name="ContinueOnError">True to continue if an encoding that isn't allocated is encountered, and return an instruction with mnemonic INVALID for it, rather than throw an exception.</param>
    /// <param name="ThrowOnUnimplemented">Throw an exception if an unimplemented instruction is encountered (rather than returning an instruction with mnemonic UNIMPLEMENTED and potentially a category). All instructions are implemented at the moment.</param>
    public readonly record struct Options(bool RemapAliases, bool ContinueOnError, bool ThrowOnUnimplemented)
    {
        /// <summary>
        /// True to decode the instructions of Apple's matrix coprocessor (AMX), which the CPUs of Macs, iPhones and iPads have.
        /// <br/>
        /// Off by default: ARM reserves these encodings and Apple doesn't document them, so on any other CPU they are undefined.
        /// </summary>
        public bool DecodeAppleAmx { get; init; } = false;

        public static Options Default { get; } = new(true, false, true);
        public static Options IgnoreErrors { get; } = Default with { ContinueOnError = true, ThrowOnUnimplemented = false };
    }

    /// <summary>
    /// Disassembles all instructions in the specified <paramref name="input"/>. The length of the input span must be a multiple of 4 bytes, as each instruction is 4 bytes.
    /// </summary>
    /// <param name="input">The assembly code to disassemble</param>
    /// <param name="virtualAddress">The virtual address of the first instruction, used to get correct values for PC-relative reads/writes/jumps</param>
    /// <param name="endVirtualAddress">The end virtual address after all instructions are read</param>
    /// <param name="options">The disassembly options</param>
    /// <returns>A <see cref="List{T}"/> containing disassembled instructions</returns>
    /// <exception cref="Exception">If an undefined instruction is encountered or if an unexpected error occurs, unless <see cref="Options.ContinueOnError"/> is set.</exception>
    public static List<Arm64Instruction> Disassemble(ReadOnlySpan<byte> input, ulong virtualAddress, out ulong endVirtualAddress, Options? options = null)
    {
        endVirtualAddress = virtualAddress + (ulong)input.Length;

        if (input.Length % 4 != 0)
            throw new("Arm64 instructions are 4 bytes, therefore the assembly to disassemble must be a multiple of 4 bytes");

        var ret = new List<Arm64Instruction>(input.Length / 4);

        foreach (var instruction in Disassemble(input, virtualAddress, options))
        {
            ret.Add(instruction);
        }

        return ret;
    }

    /// <summary>
    /// Iteratively disassembles instructions in the specified <paramref name="input"/>.
    /// </summary>
    /// <param name="input">The assembly code to disassemble</param>
    /// <param name="virtualAddress">The virtual address of the first instruction, used to get correct values for PC-relative reads/writes/jumps</param>
    /// <param name="options">The disassembly options</param>
    /// <returns>An enumerable which disassembles each instruction in turn as it is enumerated, returning an <see cref="Arm64Instruction"/> for each one.</returns>
    /// <exception cref="Exception">If an undefined instruction is encountered or if an unexpected error occurs, unless <see cref="Options.ContinueOnError"/> is set.</exception>
    public static IEnumerable<Arm64Instruction> Disassemble(byte[] input, ulong virtualAddress, Options? options = null)
    {
        for (var i = 0; i < input.Length; i += 4)
        {
            var rawBytes = input.AsSpan(i, 4);
            yield return DisassembleSingleInstruction(rawBytes, i, virtualAddress, options ?? Options.Default);
        }
    }

    /// <inheritdoc cref="Disassemble(byte[],ulong,System.Nullable{Disarm.Disassembler.Options})"/>
    public static IEnumerable<Arm64Instruction> Disassemble(ReadOnlyMemory<byte> input, ulong virtualAddress, Options? options = null)
    {
        for (var i = 0; i < input.Length; i += 4)
        {
            var rawBytes = input.Slice(i, 4).Span;
            yield return DisassembleSingleInstruction(rawBytes, i, virtualAddress, options ?? Options.Default);
        }
    }

    /// <inheritdoc cref="Disassemble(byte[],ulong,System.Nullable{Disarm.Disassembler.Options})"/>
    public static unsafe IEnumerable<Arm64Instruction> Disassemble(byte* input, int inputLength, ulong virtualAddress, Options? options = null)
    {
        return new NativeMemoryEnumerator(input, inputLength, virtualAddress, options ?? Options.Default);
    }

    private unsafe class NativeMemoryEnumerator : IEnumerable<Arm64Instruction>, IEnumerator<Arm64Instruction>
    {
        private readonly byte* _input;
        private readonly int _inputLength;
        private readonly ulong _virtualAddress;
        private readonly Options _options;

        private int _offset;
        private Arm64Instruction _current;

        internal NativeMemoryEnumerator(byte* input, int inputLength, ulong virtualAddress, Options options)
        {
            _input = input;
            _inputLength = inputLength;
            _virtualAddress = virtualAddress;
            _options = options;
        }

        public bool MoveNext()
        {
            if (_offset < _inputLength)
            {
                //Slicing throws like it does for the other inputs when less than an instruction is left, instead of reading what is behind the input
                var rawBytes = new ReadOnlySpan<byte>(_input, _inputLength).Slice(_offset, 4);
                _current = DisassembleSingleInstruction(rawBytes, _offset, _virtualAddress, _options);
                _offset += 4;
                return true;
            }

            _current = default;
            return false;
        }

        public void Reset()
        {
            _offset = 0;
            _current = default;
        }

        public Arm64Instruction Current => _current;
        object IEnumerator.Current => Current;

        public void Dispose()
        {
        }

        //A new one, so that the input can be enumerated more than once
        public IEnumerator<Arm64Instruction> GetEnumerator() => new NativeMemoryEnumerator(_input, _inputLength, _virtualAddress, _options);
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    /// <inheritdoc cref="Disassemble(byte[],ulong,System.Nullable{Disarm.Disassembler.Options})"/>
    public static SpanEnumerator Disassemble(ReadOnlySpan<byte> input, ulong virtualAddress, Options? options = null)
    {
        return new SpanEnumerator(input, virtualAddress, options ?? Options.Default);
    }

    public ref struct SpanEnumerator
    {
        private readonly ReadOnlySpan<byte> _input;
        private readonly ulong _virtualAddress;
        private readonly Options _options;

        private int _offset = 0;
        private Arm64Instruction _current = default;

        internal SpanEnumerator(ReadOnlySpan<byte> input, ulong virtualAddress, Options options)
        {
            _input = input;
            _virtualAddress = virtualAddress;
            _options = options;
        }

        public bool MoveNext()
        {
            if (_offset < _input.Length)
            {
                _current = DisassembleSingleInstruction(_input.Slice(_offset, 4), _offset, _virtualAddress, _options);
                _offset += 4;
                return true;
            }

            _current = default;
            return false;
        }

        public void Reset()
        {
            _offset = 0;
            _current = default;
        }

        public Arm64Instruction Current => _current;

        public void Dispose()
        {
        }

        public SpanEnumerator GetEnumerator() => this;
    }

    private static Arm64Instruction DisassembleSingleInstruction(ReadOnlySpan<byte> rawBytes, int offset, ulong virtualAddress, Options options)
    {
        var rawInstruction = BinaryPrimitives.ReadUInt32LittleEndian(rawBytes);

        Arm64Instruction instruction;

        try
        {
            instruction = options.DecodeAppleAmx && AppleAmx.IsAmx(rawInstruction)
                ? AppleAmx.Disassemble(rawInstruction)
                : DisassembleSingleInstruction(rawInstruction, options.RemapAliases);
            instruction.Address = virtualAddress + (ulong)offset;

            if (instruction.Mnemonic == Arm64Mnemonic.INVALID && !options.ContinueOnError)
                throw new Arm64UndefinedInstructionException("The encoding is not allocated");
        }
        catch (Arm64UndefinedInstructionException e)
        {
            if (!options.ContinueOnError)
                throw new($"Encountered undefined instruction 0x{rawInstruction:X8} at offset {offset}. Undefined reason: {e.Message}", e);

            instruction = Arm64Instruction.Undefined;
            instruction.Address = virtualAddress + (ulong)offset;
        }
        catch (Exception e)
        {
            if (!options.ContinueOnError)
                throw new($"Unhandled and unexpected exception disassembling instruction 0x{rawInstruction:X8} at offset {offset}", e);

            instruction = Arm64Instruction.Undefined;
            instruction.Address = virtualAddress + (ulong)offset;
        }

        if (options.ThrowOnUnimplemented && instruction.Mnemonic == Arm64Mnemonic.UNIMPLEMENTED)
        {
            throw new NotImplementedException($"Encountered an unimplemented instruction belonging to category {instruction.MnemonicCategory}: 0x{rawInstruction:X8} at offset {offset} (0x{offset:X}) (va 0x{virtualAddress + (ulong)offset:X8})");
        }

        return instruction;
    }

    internal static Arm64Instruction DisassembleSingleInstruction(uint instruction, bool remapAliases = true)
    {
        //Bits 25-28 define the kind of instruction
        var type = (instruction >> 25) & 0b1111;

        //Without the top bit, kind 0 is reserved rather than SME, and UDF is the only instruction there
        if (type == 0 && !instruction.TestBit(31))
        {
            if (instruction >> 16 != 0)
                return Arm64Instruction.Undefined;

            return new()
            {
                Mnemonic = Arm64Mnemonic.UDF,
                MnemonicCategory = Arm64MnemonicCategory.Exception,
                Op0 = Arm64Operand.FromImmediate(instruction & 0xFFFF),
            };
        }

        if (type is 0b0001 or 0b0011)
            return Arm64Instruction.Undefined;

        var decoded = type switch
        {
            0 => Arm64Sme.Disassemble(instruction), //SME (Scalable Matrix Extension, ARM v9)

            0b0010 => Arm64Sve.Disassemble(instruction), //SVE (Scalable Vector Extension, ARM v8.2)

            //For these two the last bit is irrelevant here
            0b1000 or 0b1001 => Arm64DataProcessingImmediate.Disassemble(instruction), //Data processing: immediate  
            0b1010 or 0b1011 => DisassembleBranchExceptionSystemInstruction(instruction), //Branches/Exceptions/System instructions

            //Just need to be 0100, ignoring odd bits (X1X0) - so last bit must be 0 and 2nd from left must be 1, other two are irrelevant
            0b1110 or 0b1100 or 0b0110 or 0b0100 => IsStructureLoadOrStore(instruction) ? Arm64StructureLoadsStores.Disassemble(instruction) : Arm64LoadsStores.Disassemble(instruction), //Loads/Stores 

            //For these two the first bit is irrelevant here
            0b1101 or 0b0101 => Arm64DataProcessingRegister.Disassemble(instruction), //Data processing: register
            _ => Arm64Simd.Disassemble(instruction), //Advanced SIMD data processing
        };

        if (remapAliases && decoded.Mnemonic is not (Arm64Mnemonic.INVALID or Arm64Mnemonic.UNIMPLEMENTED))
            RemapAlias(ref decoded, instruction, type);

        return decoded;
    }

    private static bool IsStructureLoadOrStore(uint instruction) => (instruction & 0xBE000000) == 0x0C000000;

    private static void RemapAlias(ref Arm64Instruction decoded, uint instruction, uint type)
    {
        switch (type)
        {
            case 0:
                Arm64Sme.RemapAlias(ref decoded, instruction);
                break;
            case 0b0010:
                Arm64Sve.RemapAlias(ref decoded, instruction);
                break;
            case 0b1000 or 0b1001 or 0b1101 or 0b0101:
                Arm64DataProcessingAliases.RemapAlias(ref decoded, instruction);
                break;
            case 0b1010 or 0b1011:
                Arm64SystemAliases.RemapAlias(ref decoded, instruction);
                break;
            //The loads and stores of structures have no aliases
            case 0b1110 or 0b1100 or 0b0110 or 0b0100 when !IsStructureLoadOrStore(instruction):
                Arm64LoadStoreAliases.RemapAlias(ref decoded, instruction);
                break;
            case 0b0111 or 0b1111:
                Arm64Simd.RemapAlias(ref decoded, instruction);
                break;
        }
    }

    private static Arm64Instruction DisassembleBranchExceptionSystemInstruction(uint instruction) => (instruction >> 24) switch
    {
        0x54 => Arm64Branches.ConditionalBranchImmediate(instruction),
        (>= 0x14 and <= 0x17) or (>= 0x94 and <= 0x97) => Arm64Branches.UnconditionalBranchImmediate(instruction),
        0x55 => Arm64Branches.ReturnWithSigningAddress(instruction),
        0x34 or 0x35 or 0xB4 or 0xB5 => Arm64Branches.CompareAndBranch(instruction),
        0x74 or 0x75 or 0xF4 or 0xF5 => Arm64Branches.CompareValuesAndBranch(instruction),
        0x36 or 0x37 or 0xB6 or 0xB7 => Arm64Branches.TestAndBranch(instruction),
        0xD6 or 0xD7 => Arm64Branches.UnconditionalBranchRegister(instruction),
        0xD4 => Arm64ExceptionGeneration.Disassemble(instruction),
        0xD5 => Arm64System.Disassemble(instruction),
        _ => Arm64Instruction.Undefined,
    };
}
