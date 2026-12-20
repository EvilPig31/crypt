namespace Lab4;

public interface IKeySchedule
{
    byte[][] ExpandKey(byte[] key);
}

public delegate void BoundRound(ReadOnlySpan<byte> input, Span<byte> output);

public interface IRoundFunction
{
    byte[] Transform(byte[] input, byte[] roundKey);

    BoundRound Bind(byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(roundKey);
        byte[] key = (byte[])roundKey.Clone();
        return (input, output) =>
        {
            byte[] result = Transform(input.ToArray(), (byte[])key.Clone());
            if (result is null || result.Length != output.Length)
                throw new InvalidOperationException("Раундовая функция вернула блок неверной длины.");
            result.CopyTo(output);
        };
    }
}

public interface IBlockCipher
{
    int BlockSize { get; }
    void SetKey(byte[] key);
    byte[] EncryptBlock(byte[] block);
    byte[] DecryptBlock(byte[] block);

    void EncryptBlock(ReadOnlySpan<byte> block, Span<byte> destination) =>
        CopyBlock(EncryptBlock(block.ToArray()), destination);

    void DecryptBlock(ReadOnlySpan<byte> block, Span<byte> destination) =>
        CopyBlock(DecryptBlock(block.ToArray()), destination);

    private static void CopyBlock(byte[] block, Span<byte> destination)
    {
        if (block is null || block.Length != destination.Length)
            throw new InvalidOperationException("Алгоритм вернул блок неверной длины.");
        block.CopyTo(destination);
    }
}
