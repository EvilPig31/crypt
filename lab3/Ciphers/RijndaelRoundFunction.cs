namespace Lab3;

public sealed class RijndaelRoundFunction : IRoundFunction
{
    private readonly int blockSize;
    private readonly int columns;
    private readonly int[] offsets;
    private readonly RijndaelTables tables;

    public RijndaelRoundFunction(int blockSize = 16, byte modulus = GaloisFieldService.StandardModulus)
        : this(blockSize, RijndaelTables.ForModulus(modulus)) { }

    internal RijndaelRoundFunction(int blockSize, RijndaelTables tables)
    {
        RijndaelCipher.ValidateBlockSize(blockSize);
        this.blockSize = blockSize;
        this.tables = tables;
        columns = blockSize / 4;
        offsets = columns == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
    }

    public byte[] Transform(byte[] input, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(roundKey);
        if (input.Length != blockSize || roundKey.Length != blockSize)
            throw new ArgumentException($"Блок и ключ раунда должны содержать по {blockSize} байт.");
        byte[] result = (byte[])input.Clone();
        Forward(result, roundKey, finalRound: false);
        return result;
    }

    internal void Forward(Span<byte> state, ReadOnlySpan<byte> roundKey, bool finalRound)
    {
        Substitute(state, tables.Forward);
        ShiftRows(state, inverse: false);
        if (!finalRound)
            MixColumns(state, inverse: false);
        AddRoundKey(state, roundKey);
    }

    internal void Inverse(Span<byte> state, ReadOnlySpan<byte> roundKey, bool finalRound)
    {
        ShiftRows(state, inverse: true);
        Substitute(state, tables.Inverse);
        AddRoundKey(state, roundKey);
        if (!finalRound)
            MixColumns(state, inverse: true);
    }

    internal static void AddRoundKey(Span<byte> state, ReadOnlySpan<byte> key)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] ^= key[i];
    }

    private static void Substitute(Span<byte> state, byte[] sbox)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] = sbox[state[i]];
    }

    private void ShiftRows(Span<byte> state, bool inverse)
    {
        Span<byte> rowBytes = stackalloc byte[8];
        for (int row = 1; row < 4; row++)
        {
            for (int column = 0; column < columns; column++)
                rowBytes[column] = state[4 * column + row];
            int shift = inverse ? columns - offsets[row] : offsets[row];
            for (int column = 0; column < columns; column++)
                state[4 * column + row] = rowBytes[(column + shift) % columns];
        }
    }

    private void MixColumns(Span<byte> state, bool inverse)
    {
        byte[][] m = tables.Multiplication;
        for (int index = 0; index < state.Length; index += 4)
        {
            byte a = state[index], b = state[index + 1], c = state[index + 2], d = state[index + 3];
            if (inverse)
            {
                state[index] = (byte)(m[14][a] ^ m[11][b] ^ m[13][c] ^ m[9][d]);
                state[index + 1] = (byte)(m[9][a] ^ m[14][b] ^ m[11][c] ^ m[13][d]);
                state[index + 2] = (byte)(m[13][a] ^ m[9][b] ^ m[14][c] ^ m[11][d]);
                state[index + 3] = (byte)(m[11][a] ^ m[13][b] ^ m[9][c] ^ m[14][d]);
            }
            else
            {
                state[index] = (byte)(m[2][a] ^ m[3][b] ^ c ^ d);
                state[index + 1] = (byte)(a ^ m[2][b] ^ m[3][c] ^ d);
                state[index + 2] = (byte)(a ^ b ^ m[2][c] ^ m[3][d]);
                state[index + 3] = (byte)(m[3][a] ^ b ^ c ^ m[2][d]);
            }
        }
    }
}
