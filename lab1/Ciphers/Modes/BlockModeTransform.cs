using System.Numerics;

namespace Lab1;

public enum CipherMode
{
    Ecb,
    Cbc,
    Pcbc,
    Cfb,
    Ofb,
    Ctr,
    RandomDelta
}

internal sealed class BlockModeTransform(IBlockCipher cipher, CipherMode mode, byte[] state, bool decrypting, BigInteger? delta = null)
{
    private readonly int size = cipher.BlockSize;
    private readonly BigInteger initial = mode is CipherMode.Ctr or CipherMode.RandomDelta ? ReadWord(state) : 0;
    private readonly BigInteger step = mode == CipherMode.RandomDelta
        ? delta ?? throw new ArgumentException("Для Random Delta требуется дельта.", nameof(delta)) : 1;
    private readonly BigInteger counterMask = (BigInteger.One << (8 * cipher.BlockSize)) - 1;
    private ulong blockOffset;

    internal void Transform(byte[] input, byte[] output, int length, CancellationToken token)
    {
        int blocks = length / size;
        if (blocks == 0)
            return;
        if (mode == CipherMode.RandomDelta)
        {
            BigInteger range = counterMask + 1;
            BigInteger cycle = range / BigInteger.GreatestCommonDivisor(range, step);
            if ((BigInteger)blockOffset + blocks > cycle)
                throw new InvalidDataException("Дельта Random Delta приводит к повтору счётчика.");
        }

        bool independent = mode is CipherMode.Ecb or CipherMode.Ctr or CipherMode.RandomDelta
            || (decrypting && mode is (CipherMode.Cbc or CipherMode.Pcbc or CipherMode.Cfb));
        if (independent)
        {
            if (blocks >= 256 && Environment.ProcessorCount > 1)
            {
                const int blocksPerRange = 64;
                Parallel.For(0, (blocks + blocksPerRange - 1) / blocksPerRange,
                    new ParallelOptions { CancellationToken = token }, range =>
                    {
                        int start = range * blocksPerRange;
                        ProcessIndependent(input, output, start, Math.Min(start + blocksPerRange, blocks), token);
                    });
            }
            else
            {
                ProcessIndependent(input, output, 0, blocks, token);
            }

            if (decrypting && mode == CipherMode.Pcbc)
                FinishPcbc(input, output, blocks, token);
            if (decrypting && mode is (CipherMode.Cbc or CipherMode.Cfb))
                input.AsSpan(length - size, size).CopyTo(state);
        }
        else
        {
            ProcessChained(input, output, blocks, token);
        }
        blockOffset += (uint)blocks;
    }

    private void ProcessIndependent(byte[] input, byte[] output, int start, int end, CancellationToken token)
    {
        Span<byte> work = stackalloc byte[size];
        Span<byte> counter = stackalloc byte[size];
        for (int block = start; block < end; block++)
        {
            token.ThrowIfCancellationRequested();
            int offset = block * size;
            ReadOnlySpan<byte> source = input.AsSpan(offset, size);
            Span<byte> destination = output.AsSpan(offset, size);
            switch (mode)
            {
                case CipherMode.Ecb when !decrypting:
                    cipher.EncryptBlock(source, destination);
                    break;
                case CipherMode.Ecb:
                case CipherMode.Pcbc:
                    cipher.DecryptBlock(source, destination);
                    break;
                case CipherMode.Cbc:
                    cipher.DecryptBlock(source, work);
                    Xor(work, PreviousCipherBlock(input, offset), destination);
                    break;
                case CipherMode.Cfb:
                    cipher.EncryptBlock(PreviousCipherBlock(input, offset), work);
                    Xor(source, work, destination);
                    break;
                case CipherMode.Ctr:
                case CipherMode.RandomDelta:
                    WriteWord(counter, (initial + step * (blockOffset + (uint)block)) & counterMask);
                    cipher.EncryptBlock(counter, work);
                    Xor(source, work, destination);
                    break;
            }
        }
    }

    private ReadOnlySpan<byte> PreviousCipherBlock(byte[] input, int offset) =>
        offset == 0 ? state : input.AsSpan(offset - size, size);

    private void FinishPcbc(byte[] input, byte[] output, int blocks, CancellationToken token)
    {
        for (int block = 0; block < blocks; block++)
        {
            token.ThrowIfCancellationRequested();
            int offset = block * size;
            Span<byte> plaintext = output.AsSpan(offset, size);
            Xor(plaintext, state, plaintext);
            Xor(plaintext, input.AsSpan(offset, size), state);
        }
    }

    private void ProcessChained(byte[] input, byte[] output, int blocks, CancellationToken token)
    {
        Span<byte> work = stackalloc byte[size];
        for (int block = 0; block < blocks; block++)
        {
            token.ThrowIfCancellationRequested();
            int offset = block * size;
            ReadOnlySpan<byte> source = input.AsSpan(offset, size);
            Span<byte> destination = output.AsSpan(offset, size);
            switch (mode)
            {
                case CipherMode.Cbc:
                    Xor(source, state, work);
                    cipher.EncryptBlock(work, destination);
                    destination.CopyTo(state);
                    break;
                case CipherMode.Pcbc:
                    Xor(source, state, work);
                    cipher.EncryptBlock(work, destination);
                    Xor(source, destination, state);
                    break;
                case CipherMode.Cfb:
                    cipher.EncryptBlock(state, work);
                    Xor(source, work, destination);
                    destination.CopyTo(state);
                    break;
                case CipherMode.Ofb:
                    cipher.EncryptBlock(state, work);
                    work.CopyTo(state);
                    Xor(source, work, destination);
                    break;
            }
        }
    }

    private static void Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> target)
    {
        for (int i = 0; i < target.Length; i++)
            target[i] = (byte)(left[i] ^ right[i]);
    }

    private static BigInteger ReadWord(ReadOnlySpan<byte> block) => new(block, isUnsigned: true, isBigEndian: true);

    private static void WriteWord(Span<byte> block, BigInteger value)
    {
        int count = value.GetByteCount(isUnsigned: true);
        if (count > block.Length)
            throw new ArgumentOutOfRangeException(nameof(value), "Число не помещается в блок.");
        block.Clear();
        value.TryWriteBytes(block[^count..], out _, isUnsigned: true, isBigEndian: true);
    }
}
