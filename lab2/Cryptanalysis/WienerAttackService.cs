using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Rsa;

namespace Lab2.Cryptanalysis;

public sealed record RecoveredRsaSecret(BigInteger D, BigInteger Phi, BigInteger P, BigInteger Q);
public sealed record WienerAttackResult(
    RecoveredRsaSecret? Recovered, IReadOnlyList<Convergent> TestedConvergents)
{
    public bool Succeeded => Recovered is not null;
}

public sealed class WienerAttackService(INumberTheoryService numbers)
{
    public INumberTheoryService Numbers { get; } = numbers ?? throw new ArgumentNullException(nameof(numbers));

    public static WienerAttackResult Attack(RsaPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        BigInteger n = publicKey.Modulus, e = publicKey.Exponent;

        var quotients = ContinuedFractions.Expand(e, n);
        var all = ContinuedFractions.GetConvergents(quotients);
        var tested = new List<Convergent>();

        foreach (var c in all)
        {
            tested.Add(c);
            if (c.Numerator.Sign > 0 && TryRecover(e, n, c.Numerator, c.Denominator, out var secret))
                return new WienerAttackResult(secret, tested);
        }

        return new WienerAttackResult(null, tested);
    }

    private static bool TryRecover(BigInteger e, BigInteger n, BigInteger k, BigInteger d,
        out RecoveredRsaSecret? secret)
    {
        secret = null;
        BigInteger ed1 = e * d - 1;
        if (ed1 % k != 0) return false;

        BigInteger phi = ed1 / k;
        BigInteger sum = n - phi + 1;            // p + q
        BigInteger disc = sum * sum - 4 * n;     // (p - q)^2
        if (disc.Sign < 0) return false;

        BigInteger root = ISqrt(disc);
        if (root * root != disc) return false;
        if (!(sum + root).IsEven) return false;

        BigInteger p = (sum - root) / 2, q = (sum + root) / 2;
        if (p < 2 || p * q != n) return false;

        secret = new RecoveredRsaSecret(d, phi, p, q);
        return true;
    }

    // floor(sqrt(x)), метод Ньютона с начальным приближением сверху
    private static BigInteger ISqrt(BigInteger x)
    {
        if (x < 2) return x;
        BigInteger r = BigInteger.One << (int)((x.GetBitLength() + 1) / 2);
        while (true)
        {
            BigInteger next = (r + x / r) >> 1;
            if (next >= r) return r;
            r = next;
        }
    }
}