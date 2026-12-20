using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Primality;
using Lab2.Randomness;
using Lab2.Rsa;

namespace Lab2.Cryptanalysis;

public sealed class VulnerableRsaKeyGenerator(INumberTheoryService numbers, IRandomSource randomSource)
{
    private const double PrimeConfidence = 0.999999;
    private readonly IPrimalityTest primality = new MillerRabinTest(numbers, randomSource);

    public INumberTheoryService Numbers { get; } = numbers ?? throw new ArgumentNullException(nameof(numbers));
    public BigIntegerSampler Sampler { get; } = new(randomSource);

    public RsaKeyPair Generate(int candidateBitLength, int maximumAttempts,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(candidateBitLength, 16);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumAttempts, 1);

        for (int attempt = 0; attempt < maximumAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var p = NextPrime(candidateBitLength, cancellationToken);
            var q = NextPrime(candidateBitLength, cancellationToken);
            if (p is null || q is null || p == q) continue;

            BigInteger pp = BigInteger.Min(p.Value, q.Value);
            BigInteger qq = BigInteger.Max(p.Value, q.Value);

            BigInteger n = pp * qq;
            BigInteger phi = (pp - 1) * (qq - 1);

            int dBits = (int)((n.GetBitLength() - 8) / 4);
            if (dBits < 3) continue;

            BigInteger lower = BigInteger.One << (dBits - 1);
            BigInteger upper = BigInteger.One << dBits;

            for (int t = 0; t < 64; t++)
            {
                BigInteger d = Sampler.Next(lower, upper, cancellationToken) | 1;
                if (81 * BigInteger.Pow(d, 4) >= n) continue;
                if (!Numbers.Gcd(d, phi).IsOne) continue;

                BigInteger e = Numbers.ModInverse(d, phi);
                if (e <= 1 || e >= phi) continue;

                BigInteger lambda = phi / Numbers.Gcd(pp - 1, qq - 1);
                return new RsaKeyPair(new RsaPublicKey(n, e), new RsaPrivateKey(n, d),
                    pp, qq, phi, lambda);
            }
        }

        throw new InvalidOperationException(
            "Не удалось сгенерировать уязвимую пару за заданное число попыток.");
    }

    private BigInteger? NextPrime(int bitLength, CancellationToken cancellationToken)
    {
        for (int i = 0; i < bitLength * 100; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            BigInteger candidate = Sampler.NextOddCandidate(bitLength);
            if (primality.Check(candidate, PrimeConfidence).IsProbablyPrime)
                return candidate;
        }
        return null;
    }
}