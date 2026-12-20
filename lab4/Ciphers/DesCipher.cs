using System.Buffers.Binary;

namespace Lab4;

public sealed class DesCipher() : FeistelNetwork(8, new DesKeySchedule(), new DesRoundFunction())
{
    protected override void PrepareBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        BinaryPrimitives.WriteUInt64BigEndian(destination,
            DesTables.Initial.Apply(BinaryPrimitives.ReadUInt64BigEndian(source)));

    protected override void FinishBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        BinaryPrimitives.WriteUInt64BigEndian(destination,
            DesTables.Final.Apply(BinaryPrimitives.ReadUInt64BigEndian(source)));
}

public sealed class DesKeySchedule : IKeySchedule
{
    private const uint HalfMask = 0x0FFF_FFFF;
    private static readonly int[] Rotations = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

    public byte[][] ExpandKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 8)
            throw new ArgumentException("Ключ DES должен содержать 8 байт.", nameof(key));

        ulong selected = DesTables.KeySelection.Apply(BinaryPrimitives.ReadUInt64BigEndian(key));
        uint left = (uint)(selected >> 28);
        uint right = (uint)selected & HalfMask;
        var roundKeys = new byte[Rotations.Length][];
        Span<byte> word = stackalloc byte[8];
        for (int round = 0; round < roundKeys.Length; round++)
        {
            left = RotateLeft28(left, Rotations[round]);
            right = RotateLeft28(right, Rotations[round]);
            ulong compressed = DesTables.KeyCompression.Apply(((ulong)left << 28) | right);
            BinaryPrimitives.WriteUInt64BigEndian(word, compressed);
            roundKeys[round] = word[2..].ToArray();
        }
        return roundKeys;
    }

    private static uint RotateLeft28(uint half, int count) =>
        ((half << count) | (half >> (28 - count))) & HalfMask;
}

public sealed class DesRoundFunction : IRoundFunction
{
    public byte[] Transform(byte[] input, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(input);
        byte[] result = new byte[4];
        Bind(roundKey)(input, result);
        return result;
    }

    public BoundRound Bind(byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(roundKey);
        if (roundKey.Length != 6)
            throw new ArgumentException("Ключ раунда DES должен содержать 6 байт.", nameof(roundKey));
        ulong key = ((ulong)BinaryPrimitives.ReadUInt16BigEndian(roundKey) << 32)
            | BinaryPrimitives.ReadUInt32BigEndian(roundKey.AsSpan(2));

        return (input, output) =>
        {
            if (input.Length != 4 || output.Length != 4)
                throw new ArgumentException("Половина блока DES должна содержать 4 байта.");

            ulong mixed = DesTables.Expansion.Apply(BinaryPrimitives.ReadUInt32BigEndian(input)) ^ key;
            uint result = 0;
            for (int box = 7; box >= 0; box--)
            {
                result |= DesTables.Substitutions[box][(int)(mixed & 63)];
                mixed >>= 6;
            }
            BinaryPrimitives.WriteUInt32BigEndian(output, result);
        };
    }
}
