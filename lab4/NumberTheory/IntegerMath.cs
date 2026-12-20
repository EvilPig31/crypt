using System.Numerics;

namespace Lab4;

internal readonly record struct PrimePower(BigInteger Prime, int Exponent);

internal static class IntegerMath
{
    internal static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);
        while (!b.IsZero)
            (a, b) = (b, a % b);
        return a;
    }

    internal static BigInteger ModPow(BigInteger value, BigInteger exponent, BigInteger modulus,
        CancellationToken token = default)
    {
        if (modulus <= 0)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть положительным.");
        if (exponent < 0)
            throw new ArgumentOutOfRangeException(nameof(exponent), "Степень должна быть неотрицательной.");

        value %= modulus;
        if (value < 0)
            value += modulus;
        BigInteger result = BigInteger.One % modulus;
        while (!exponent.IsZero)
        {
            token.ThrowIfCancellationRequested();
            if (!exponent.IsEven)
                result = result * value % modulus;
            value = value * value % modulus;
            exponent >>= 1;
        }
        return result;
    }

    internal static IReadOnlyList<PrimePower> Factorize(BigInteger value, CancellationToken token)
    {
        if (value < 1)
            throw new ArgumentOutOfRangeException(nameof(value), "Число должно быть натуральным.");

        var factors = new List<PrimePower>();
        for (BigInteger divisor = 2; divisor * divisor <= value; divisor = divisor == 2 ? 3 : divisor + 2)
        {
            token.ThrowIfCancellationRequested();
            if (value % divisor != 0)
                continue;

            int exponent = 0;
            do
            {
                value /= divisor;
                exponent++;
            } while (value % divisor == 0);
            factors.Add(new PrimePower(divisor, exponent));
        }
        if (value > 1)
            factors.Add(new PrimePower(value, 1));
        return factors;
    }

    internal static BigInteger Totient(BigInteger value, IReadOnlyList<PrimePower> factors)
    {
        foreach (var factor in factors)
            value -= value / factor.Prime;
        return value;
    }
}
