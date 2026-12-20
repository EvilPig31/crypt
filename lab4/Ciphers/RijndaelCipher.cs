namespace Lab4;

public sealed class RijndaelCipher : IBlockCipher
{
    private readonly IKeySchedule keySchedule;
    private readonly RijndaelRoundFunction roundFunction;
    private byte[][]? roundKeys;

    public int BlockSize { get; }
    public byte Modulus { get; }

    public RijndaelCipher(int blockSize = 16, byte modulus = GaloisFieldService.StandardModulus)
    {
        ValidateBlockSize(blockSize);
        var tables = RijndaelTables.ForModulus(modulus);
        BlockSize = blockSize;
        Modulus = modulus;
        keySchedule = new RijndaelKeySchedule(blockSize, tables);
        roundFunction = new RijndaelRoundFunction(blockSize, tables);
    }

    public void SetKey(byte[] key)
    {
        byte[][] expanded = keySchedule.ExpandKey(key);
        Volatile.Write(ref roundKeys, expanded);
    }

    public byte[] EncryptBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        byte[] result = new byte[BlockSize];
        EncryptBlock(block, result);
        return result;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        byte[] result = new byte[BlockSize];
        DecryptBlock(block, result);
        return result;
    }

    public void EncryptBlock(ReadOnlySpan<byte> block, Span<byte> destination)
    {
        ValidateBuffers(block, destination);
        var keys = RequireKey();
        Span<byte> state = destination[..BlockSize];
        block.CopyTo(state);
        RijndaelRoundFunction.AddRoundKey(state, keys[0]);
        for (int round = 1; round < keys.Length; round++)
            roundFunction.Forward(state, keys[round], round == keys.Length - 1);
    }

    public void DecryptBlock(ReadOnlySpan<byte> block, Span<byte> destination)
    {
        ValidateBuffers(block, destination);
        var keys = RequireKey();
        Span<byte> state = destination[..BlockSize];
        block.CopyTo(state);
        RijndaelRoundFunction.AddRoundKey(state, keys[^1]);
        for (int round = keys.Length - 2; round >= 0; round--)
            roundFunction.Inverse(state, keys[round], round == 0);
    }

    private byte[][] RequireKey() => Volatile.Read(ref roundKeys)
        ?? throw new InvalidOperationException("Сначала задайте ключ Rijndael.");

    private void ValidateBuffers(ReadOnlySpan<byte> block, Span<byte> destination)
    {
        if (block.Length != BlockSize)
            throw new ArgumentException($"Блок должен содержать {BlockSize} байт.", nameof(block));
        if (destination.Length < BlockSize)
            throw new ArgumentException($"Выходной массив должен вмещать не менее {BlockSize} байт.", nameof(destination));
    }

    internal static void ValidateBlockSize(int blockSize)
    {
        if (blockSize is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Размер блока должен быть 16, 24 или 32 байта.");
    }
}
