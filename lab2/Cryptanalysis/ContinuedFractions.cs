using System.Numerics;

namespace Lab2.Cryptanalysis;

public readonly record struct Convergent(BigInteger Numerator, BigInteger Denominator);

public static class ContinuedFractions
{
    public static IReadOnlyList<BigInteger> Expand(BigInteger numerator, BigInteger denominator)
    {
        if (denominator.IsZero) throw new ArgumentOutOfRangeException(nameof(denominator));
        if (denominator.Sign < 0) (numerator, denominator) = (-numerator, -denominator);
        var result = new List<BigInteger>();
        while (!denominator.IsZero)
        {
            var quotient = BigInteger.DivRem(numerator, denominator, out var remainder);
            if (remainder.Sign < 0)
            {
                quotient--;
                remainder += denominator;
            }
            result.Add(quotient);
            (numerator, denominator) = (denominator, remainder);
        }
        return result;
    }

    public static IReadOnlyList<Convergent> GetConvergents(IReadOnlyList<BigInteger> quotients)
    {
        ArgumentNullException.ThrowIfNull(quotients);
        var result = new List<Convergent>(quotients.Count);
        var older = new Convergent(0, 1);
        var previous = new Convergent(1, 0);
        foreach (var quotient in quotients)
        {
            if (result.Count > 0 && quotient <= 0)
                throw new ArgumentException("Частные после первого должны быть положительными.", nameof(quotients));
            var next = new Convergent(quotient * previous.Numerator + older.Numerator,
                quotient * previous.Denominator + older.Denominator);
            result.Add(next);
            (older, previous) = (previous, next);
        }
        return result;
    }
}
