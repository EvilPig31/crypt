using System.Buffers.Binary;

namespace Lab1;

public sealed class DealCipher() : FeistelNetwork(16, new DealKeySchedule(), new DesRoundAdapter(), finalSwap: false)
{
    protected override void PrepareBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        ExchangeHalves(source, destination);

    protected override void FinishBlock(ReadOnlySpan<byte> source, Span<byte> destination) =>
        ExchangeHalves(source, destination);

    private static void ExchangeHalves(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        source[8..].CopyTo(destination);
        source[..8].CopyTo(destination[8..]);
    }
}

public sealed class DealKeySchedule : IKeySchedule
{
    private static readonly DesCipher ScheduleCipher = CreateScheduleCipher();

    public byte[][] ExpandKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ DEAL должен содержать 16, 24 или 32 байта.", nameof(key));

        int chunks = key.Length / 8;
        var roundKeys = new byte[chunks == 4 ? 8 : 6][];
        Span<byte> mixed = stackalloc byte[8];
        ulong previous = 0;
        for (int round = 0; round < roundKeys.Length; round++)
        {
            ulong chunk = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8 * (round % chunks), 8));
            ulong mask = round < chunks ? 0 : 0x8000_0000_0000_0000UL >> (round - chunks);
            BinaryPrimitives.WriteUInt64BigEndian(mixed, chunk ^ previous ^ mask);
            roundKeys[round] = new byte[8];
            ScheduleCipher.EncryptBlock(mixed, roundKeys[round]);
            previous = BinaryPrimitives.ReadUInt64BigEndian(roundKeys[round]);
        }
        return roundKeys;
    }

    private static DesCipher CreateScheduleCipher()
    {
        var cipher = new DesCipher();
        cipher.SetKey(Convert.FromHexString("0123456789ABCDEF"));
        return cipher;
    }
}

public sealed class DesRoundAdapter : IRoundFunction
{
    public byte[] Transform(byte[] input, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(input);
        byte[] result = new byte[8];
        Bind(roundKey)(input, result);
        return result;
    }

    public BoundRound Bind(byte[] roundKey)
    {
        var cipher = new DesCipher();
        cipher.SetKey(roundKey);
        return cipher.EncryptBlock;
    }
}
