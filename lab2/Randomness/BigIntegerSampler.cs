using System.Numerics;

namespace Lab2.Randomness;

public sealed class BigIntegerSampler(IRandomSource source)
{
    public IRandomSource Source { get; } = source ?? throw new ArgumentNullException(nameof(source));

    public BigInteger Next(BigInteger lowerInclusive, BigInteger upperExclusive) =>
        Next(lowerInclusive, upperExclusive, CancellationToken.None);

    public BigInteger Next(BigInteger lowerInclusive, BigInteger upperExclusive, CancellationToken cancellationToken)
    {
        if (lowerInclusive >= upperExclusive)
            throw new ArgumentOutOfRangeException(nameof(upperExclusive),
                "Верхняя граница должна быть больше нижней.");

        var range = upperExclusive - lowerInclusive;
        if (range == 1) return lowerInclusive;

        var bytes = (range - 1).ToByteArray(isUnsigned: true, isBigEndian: false);
        var mask = 1;
        while (mask < bytes[^1])
            mask = (mask << 1) | 1;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Source.Fill(bytes);
            bytes[^1] &= (byte)mask;
            var candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
            if (candidate < range)
                return lowerInclusive + candidate;
        }
    }

    public BigInteger NextOddCandidate(int bitLength)
    {
        if (bitLength < 2)
            throw new ArgumentOutOfRangeException(nameof(bitLength),
                "Для кандидата в простые требуется не меньше двух битов.");

        var bytes = new byte[(bitLength - 1) / 8 + 1];
        Source.Fill(bytes);

        var topBit = (bitLength - 1) % 8;
        bytes[^1] &= (byte)((1 << (topBit + 1)) - 1);
        bytes[^1] |= (byte)(1 << topBit);
        bytes[0] |= 1;

        return new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
    }
}
