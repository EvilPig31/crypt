using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Numerics;
using Lab2.Primality;
using Lab2.Randomness;

namespace Lab2.Rsa;

public sealed class RsaService
{
    public enum PrimalityTestKind { Fermat, SolovayStrassen, MillerRabin }

    public KeyGenerator Generator { get; }
    public RsaKeyPair? CurrentKeyPair { get; private set; }

    public RsaService(PrimalityTestKind testKind, double minimumProbability, int candidateBitLength,
        INumberTheoryService numbers, IRandomSource randomSource, RsaKeyGenerationPolicy policy)
    {
        Generator = new KeyGenerator(testKind, minimumProbability, candidateBitLength,
            numbers, randomSource, policy);
    }

    public RsaKeyPair RegenerateKeys(CancellationToken cancellationToken = default)
    {
        var completePair = Generator.Generate(cancellationToken);
        CurrentKeyPair = completePair;
        return completePair;
    }

    private RsaKeyPair RequireKey() => CurrentKeyPair ??
        throw new InvalidOperationException("Сначала сгенерируйте пару ключей RSA.");

    public BigInteger EncryptRepresentative(BigInteger message)
    {
        var key = RequireKey().PublicKey;
        if (message < 0 || message >= key.Modulus)
            throw new ArgumentOutOfRangeException(nameof(message));
        return Generator.Numbers.ModPow(message, key.Exponent, key.Modulus);
    }

    public BigInteger DecryptRepresentative(BigInteger ciphertext)
    {
        var key = RequireKey().PrivateKey;
        if (ciphertext < 0 || ciphertext >= key.Modulus)
            throw new ArgumentOutOfRangeException(nameof(ciphertext));
        return Generator.Numbers.ModPow(ciphertext, key.Exponent, key.Modulus);
    }

    public sealed class KeyGenerator
    {
        public PrimalityTestKind TestKind { get; }
        public double MinimumProbability { get; }
        public int CandidateBitLength { get; }
        public INumberTheoryService Numbers { get; }
        public IRandomSource RandomSource { get; }
        public RsaKeyGenerationPolicy Policy { get; }

        public KeyGenerator(PrimalityTestKind testKind, double minimumProbability, int candidateBitLength,
            INumberTheoryService numbers, IRandomSource randomSource, RsaKeyGenerationPolicy policy)
        {
            if (!Enum.IsDefined(testKind))
                throw new ArgumentOutOfRangeException(nameof(testKind));

            ProbabilisticPrimalityTest.ValidateConfidence(minimumProbability);

            ArgumentOutOfRangeException.ThrowIfLessThan(candidateBitLength, 3);

            ArgumentNullException.ThrowIfNull(policy);
            if (policy.MinimumFermatIncrements < 1 || policy.MaximumAttempts < 1)
                throw new ArgumentOutOfRangeException(nameof(policy));

            TestKind = testKind;
            MinimumProbability = minimumProbability;
            CandidateBitLength = candidateBitLength;
            Numbers = numbers ?? throw new ArgumentNullException(nameof(numbers));
            RandomSource = randomSource ?? throw new ArgumentNullException(nameof(randomSource));
            Policy = policy;
        }

        public RsaKeyPair Generate(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var sampler = new BigIntegerSampler(RandomSource);
            ProbabilisticPrimalityTest primalityTest = TestKind switch
            {
                PrimalityTestKind.Fermat => new FermatTest(Numbers, RandomSource),
                PrimalityTestKind.SolovayStrassen => new SolovayStrassenTest(Numbers, RandomSource),
                PrimalityTestKind.MillerRabin => new MillerRabinTest(Numbers, RandomSource),
                _ => throw new ArgumentOutOfRangeException(nameof(TestKind))
            };

            var additionalTest = TestKind == PrimalityTestKind.Fermat
                ? new MillerRabinTest(Numbers, RandomSource)
                : null;
            var attempts = 0;
            BigInteger minimumPrimeDifference = BigInteger.One << Math.Max(0, CandidateBitLength - 100);

            BigInteger FindPrime(BigInteger? excluded = null)
            {
                while (attempts < Policy.MaximumAttempts)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    attempts++;

                    var candidate = sampler.NextOddCandidate(CandidateBitLength);
                    cancellationToken.ThrowIfCancellationRequested();

                    if (candidate == excluded) continue;

                    if (!primalityTest.Check(candidate, MinimumProbability, cancellationToken).IsProbablyPrime) continue;
                    cancellationToken.ThrowIfCancellationRequested();

                    if (additionalTest is not null &&
                        !additionalTest.Check(candidate, MinimumProbability, cancellationToken).IsProbablyPrime) continue;
                    cancellationToken.ThrowIfCancellationRequested();

                    return candidate;
                }

                cancellationToken.ThrowIfCancellationRequested();
                throw new InvalidOperationException("Исчерпан общий лимит кандидатов при генерации RSA.");
            }

            while (true)
            {
                var p = FindPrime();
                var q = FindPrime(p);
                if (BigInteger.Abs(p - q) <= minimumPrimeDifference) continue;
                var n = p * q;
                var ceilSqrt = IntegerMath.FloorSqrt(n);
                if (ceilSqrt * ceilSqrt < n) ceilSqrt++;
                if ((p + q) / 2 - ceilSqrt < Policy.MinimumFermatIncrements) continue;

                var phi = (p - 1) * (q - 1);
                var e = SelectPublicExponent(phi, cancellationToken);
                var d = Numbers.ModInverse(e, phi);
                if ((e * d - 1) % phi != 0)
                    throw new InvalidOperationException("Нарушено условие e*d ≡ 1 (mod phi).");
                if (d * d <= n) continue;

                var lambda = Numbers.Lcm(p - 1, q - 1);
                cancellationToken.ThrowIfCancellationRequested();
                return new(new(n, e), new(n, d), p, q, phi, lambda);
            }
        }

        private BigInteger SelectPublicExponent(BigInteger phi, CancellationToken cancellationToken)
        {
            BigInteger e = 65537;
            if (e >= phi || Numbers.Gcd(e, phi) != 1)
            {
                e = 3;
                while (e < phi && Numbers.Gcd(e, phi) != 1)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    e += 2;
                }
            }

            if (e <= 1 || e >= phi || Numbers.Gcd(e, phi) != 1)
                throw new InvalidOperationException("Не удалось выбрать открытую экспоненту RSA.");

            return e;
        }
    }
}
