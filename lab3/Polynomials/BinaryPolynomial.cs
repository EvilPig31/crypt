using System.Numerics;

namespace Lab3;

internal static class BinaryPolynomial
{
    internal static int Degree(BigInteger polynomial) => checked((int)(polynomial.GetBitLength() - 1));

    internal static BigInteger Multiply(BigInteger left, BigInteger right)
    {
        BigInteger result = 0;
        while (!right.IsZero)
        {
            if (!right.IsEven)
                result ^= left;
            left <<= 1;
            right >>= 1;
        }
        return result;
    }

    internal static BigInteger Remainder(BigInteger dividend, BigInteger divisor) => Divide(dividend, divisor).Remainder;

    private static (BigInteger Quotient, BigInteger Remainder) Divide(BigInteger dividend, BigInteger divisor)
    {
        if (divisor.IsZero)
            throw new DivideByZeroException("Деление на нулевой полином.");

        BigInteger quotient = 0;
        int divisorDegree = Degree(divisor);
        for (int offset = Degree(dividend) - divisorDegree; offset >= 0; offset = Degree(dividend) - divisorDegree)
        {
            quotient |= BigInteger.One << offset;
            dividend ^= divisor << offset;
        }
        return (quotient, dividend);
    }

    private static BigInteger Gcd(BigInteger left, BigInteger right)
    {
        while (!right.IsZero)
            (left, right) = (right, Remainder(left, right));
        return left;
    }

    internal static IReadOnlyList<BigInteger> Factorize(BigInteger polynomial, CancellationToken token)
    {
        if (polynomial <= 0)
            throw new ArgumentOutOfRangeException(nameof(polynomial), "Полином должен быть положительной битовой маской.");

        var factors = new List<BigInteger>();
        var pending = new Stack<BigInteger>();
        pending.Push(polynomial);
        while (pending.TryPop(out var current))
        {
            token.ThrowIfCancellationRequested();
            if (current.IsOne)
                continue;

            BigInteger divisor = FindFactor(current, token);
            if (divisor == current)
                factors.Add(current);
            else
            {
                var (quotient, remainder) = Divide(current, divisor);
                if (divisor.IsOne || !remainder.IsZero)
                    throw new InvalidOperationException("Не удалось разделить приводимый полином.");
                pending.Push(divisor);
                pending.Push(quotient);
            }
        }
        factors.Sort();
        return factors;
    }

    private static BigInteger FindFactor(BigInteger polynomial, CancellationToken token)
    {
        int degree = Degree(polynomial);
        const int x = 2;
        BigInteger power = x;
        for (int d = 1; d <= degree / 2; d++)
        {
            token.ThrowIfCancellationRequested();
            power = SquareMod(power, polynomial);
            BigInteger divisor = Gcd(power ^ x, polynomial);
            if (divisor.IsOne)
                continue;
            if (divisor != polynomial)
                return divisor;

            for (int bit = 1; bit < degree; bit++)
            {
                token.ThrowIfCancellationRequested();
                BigInteger term = BigInteger.One << bit;
                BigInteger trace = term;
                for (int i = 1; i < d; i++)
                {
                    token.ThrowIfCancellationRequested();
                    term = SquareMod(term, polynomial);
                    trace ^= term;
                }
                divisor = Gcd(trace, polynomial);
                if (!divisor.IsOne && divisor != polynomial)
                    return divisor;
            }
        }
        return polynomial;
    }

    private static BigInteger SquareMod(BigInteger value, BigInteger modulus)
    {
        BigInteger square = 0;
        for (int bit = 0; !value.IsZero; bit += 2, value >>= 1)
        {
            if (!value.IsEven)
                square |= BigInteger.One << bit;
        }
        return Remainder(square, modulus);
    }
}
