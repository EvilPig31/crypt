namespace Lab4;

public class FeistelNetwork : IBlockCipher
{
    private readonly IKeySchedule keySchedule;
    private readonly IRoundFunction roundFunction;
    private readonly bool finalSwap;
    private BoundRound[]? rounds;

    public int BlockSize { get; }

    public FeistelNetwork(int blockSize, IKeySchedule keySchedule, IRoundFunction roundFunction,
        bool finalSwap = true)
    {
        if (blockSize <= 0 || blockSize % 2 != 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Размер блока должен быть положительным чётным числом.");
        this.keySchedule = keySchedule ?? throw new ArgumentNullException(nameof(keySchedule));
        this.roundFunction = roundFunction ?? throw new ArgumentNullException(nameof(roundFunction));
        this.finalSwap = finalSwap;
        BlockSize = blockSize;
    }

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[][] keys = keySchedule.ExpandKey((byte[])key.Clone());
        if (keys is null || keys.Length == 0)
            throw new InvalidOperationException("Расписание ключей должно содержать хотя бы один раунд.");

        var prepared = new BoundRound[keys.Length];
        for (int i = 0; i < keys.Length; i++)
        {
            if (keys[i] is null)
                throw new InvalidOperationException($"Отсутствует ключ раунда {i + 1}.");
            prepared[i] = roundFunction.Bind(keys[i])
                ?? throw new InvalidOperationException($"Отсутствует функция раунда {i + 1}.");
        }

        Volatile.Write(ref rounds, prepared);
    }

    public byte[] EncryptBlock(byte[] block) => TransformArray(block, decrypting: false);
    public byte[] DecryptBlock(byte[] block) => TransformArray(block, decrypting: true);

    public void EncryptBlock(ReadOnlySpan<byte> block, Span<byte> destination) =>
        Transform(block, destination, decrypting: false);

    public void DecryptBlock(ReadOnlySpan<byte> block, Span<byte> destination) =>
        Transform(block, destination, decrypting: true);

    protected virtual void PrepareBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        source.CopyTo(destination);

    protected virtual void FinishBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        source.CopyTo(destination);

    private byte[] TransformArray(byte[] block, bool decrypting)
    {
        ArgumentNullException.ThrowIfNull(block);
        var result = new byte[BlockSize];
        Transform(block, result, decrypting);
        return result;
    }

    private void Transform(ReadOnlySpan<byte> block, Span<byte> destination, bool decrypting)
    {
        if (block.Length != BlockSize || destination.Length != BlockSize)
            throw new ArgumentException($"Входной и выходной блоки должны содержать {BlockSize} байт.");
        BoundRound[] currentRounds = Volatile.Read(ref rounds)
            ?? throw new InvalidOperationException("Сначала вызовите SetKey.");
        int halfSize = BlockSize / 2;
        Span<byte> state = BlockSize <= 256 ? stackalloc byte[BlockSize] : new byte[BlockSize];
        Span<byte> roundOutput = halfSize <= 128 ? stackalloc byte[halfSize] : new byte[halfSize];
        PrepareBlock(block, state);
        Span<byte> left = state[..halfSize];
        Span<byte> right = state[halfSize..];

        if (decrypting && !finalSwap)
            SwapContents(left, right, roundOutput);

        for (int round = 0; round < currentRounds.Length; round++)
        {
            int keyIndex = decrypting ? currentRounds.Length - 1 - round : round;
            currentRounds[keyIndex](right, roundOutput);
            for (int i = 0; i < halfSize; i++)
                left[i] ^= roundOutput[i];

            Span<byte> previousLeft = left;
            left = right;
            right = previousLeft;
        }

        if (finalSwap || decrypting)
        {
            Span<byte> previousLeft = left;
            left = right;
            right = previousLeft;
        }

        Span<byte> combined = BlockSize <= 256 ? stackalloc byte[BlockSize] : new byte[BlockSize];
        left.CopyTo(combined);
        right.CopyTo(combined[halfSize..]);
        FinishBlock(combined, destination);
    }

    private static void SwapContents(Span<byte> left, Span<byte> right, Span<byte> temporary)
    {
        left.CopyTo(temporary);
        right.CopyTo(left);
        temporary.CopyTo(right);
    }
}
