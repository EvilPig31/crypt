namespace Lab1;

public sealed class TripleDesCipher : IBlockCipher
{
    private DesCipher[]? ciphers;
    public int BlockSize => 8;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24))
            throw new ArgumentException("Ключ TripleDES должен содержать 16 или 24 байта.", nameof(key));

        var prepared = new DesCipher[3];
        for (int i = 0; i < prepared.Length; i++)
        {
            prepared[i] = new DesCipher();
            prepared[i].SetKey(key.AsSpan(i * 8 % key.Length, 8).ToArray());
        }
        Volatile.Write(ref ciphers, prepared);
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
        var current = GetCiphers(block, destination);
        Span<byte> first = stackalloc byte[8];
        Span<byte> second = stackalloc byte[8];
        current[0].EncryptBlock(block, first);
        current[1].DecryptBlock(first, second);
        current[2].EncryptBlock(second, destination);
    }

    public void DecryptBlock(ReadOnlySpan<byte> block, Span<byte> destination)
    {
        var current = GetCiphers(block, destination);
        Span<byte> first = stackalloc byte[8];
        Span<byte> second = stackalloc byte[8];
        current[2].DecryptBlock(block, first);
        current[1].EncryptBlock(first, second);
        current[0].DecryptBlock(second, destination);
    }

    private DesCipher[] GetCiphers(ReadOnlySpan<byte> block, Span<byte> destination)
    {
        if (block.Length != BlockSize || destination.Length != BlockSize)
            throw new ArgumentException("Входной и выходной блоки должны содержать 8 байт.");
        return Volatile.Read(ref ciphers) ?? throw new InvalidOperationException("Сначала вызовите SetKey.");
    }
}
