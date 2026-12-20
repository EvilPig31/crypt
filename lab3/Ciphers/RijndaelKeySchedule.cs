namespace Lab3;

public sealed class RijndaelKeySchedule : IKeySchedule
{
    private readonly int blockSize;
    private readonly RijndaelTables tables;
    private readonly GaloisFieldService field = new();

    public RijndaelKeySchedule(int blockSize = 16, byte modulus = GaloisFieldService.StandardModulus)
        : this(blockSize, RijndaelTables.ForModulus(modulus)) { }

    internal RijndaelKeySchedule(int blockSize, RijndaelTables tables)
    {
        RijndaelCipher.ValidateBlockSize(blockSize);
        this.blockSize = blockSize;
        this.tables = tables;
    }

    public byte[][] ExpandKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ Rijndael должен содержать 16, 24 или 32 байта.", nameof(key));

        int nk = key.Length / 4, nb = blockSize / 4;
        int rounds = Math.Max(nk, nb) + 6;
        int wordCount = nb * (rounds + 1);
        var words = new byte[wordCount * 4];
        key.CopyTo(words, 0);

        byte[] sbox = tables.Forward;
        byte roundConstant = 1;
        Span<byte> previous = stackalloc byte[4];
        for (int word = nk; word < wordCount; word++)
        {
            words.AsSpan(4 * (word - 1), 4).CopyTo(previous);
            if (word % nk == 0)
            {
                byte first = previous[0];
                previous[0] = previous[1];
                previous[1] = previous[2];
                previous[2] = previous[3];
                previous[3] = first;
                Substitute(previous, sbox);
                previous[0] ^= roundConstant;
                roundConstant = field.Multiply(roundConstant, 2, tables.Modulus);
            }
            else if (nk == 8 && word % nk == 4)
            {
                Substitute(previous, sbox);
            }

            for (int i = 0; i < 4; i++)
                words[word * 4 + i] = (byte)(words[(word - nk) * 4 + i] ^ previous[i]);
        }

        var roundKeys = new byte[rounds + 1][];
        for (int round = 0; round < roundKeys.Length; round++)
            roundKeys[round] = words.AsSpan(round * blockSize, blockSize).ToArray();
        return roundKeys;
    }

    private static void Substitute(Span<byte> word, byte[] sbox)
    {
        for (int i = 0; i < word.Length; i++)
            word[i] = sbox[word[i]];
    }
}
