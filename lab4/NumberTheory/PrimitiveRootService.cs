using System.Numerics;

namespace Lab4;

public sealed record PrimitiveRootResult(BigInteger Modulus, BigInteger Totient, BigInteger? Generator,
    BigInteger Count, IEnumerable<BigInteger> Roots);

public readonly record struct RangeResult(int Moduli, int ModuliWithRoots, long RootCount, long RootSum);

public sealed class PrimitiveRootService
{
    private sealed record Parameters(BigInteger Modulus, BigInteger Order, BigInteger? Generator,
        BigInteger Count, IReadOnlyList<PrimePower> OrderFactors);

    public PrimitiveRootResult FindAll(BigInteger modulus, CancellationToken token = default)
    {
        Parameters parameters = Analyze(modulus, token);
        return new PrimitiveRootResult(modulus, parameters.Order, parameters.Generator,
            parameters.Count, Enumerate(parameters, token));
    }

    public RangeResult CalculateRange(int maximum = 100_000, CancellationToken token = default,
        Action<int, long>? progress = null)
    {
        if (maximum is < 2 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(maximum), "Для диапазона укажите число от 2 до 100000.");

        var coprime = new byte[maximum + 1];
        int withRoots = 0;
        long rootCount = 0, rootSum = 0;
        for (int modulus = 2; modulus <= maximum; modulus++)
        {
            token.ThrowIfCancellationRequested();
            Parameters parameters = Analyze(modulus, token);
            if (parameters.Generator is BigInteger generator)
            {
                withRoots++;
                int order = (int)parameters.Order;
                MarkCoprime(coprime.AsSpan(0, order + 1), parameters.OrderFactors);

                long value = 1, count = 0, sum = 0;
                long g = (long)generator;
                for (int exponent = 1; exponent <= order; exponent++)
                {
                    if ((exponent & 4095) == 0)
                        token.ThrowIfCancellationRequested();
                    value = value * g % modulus;
                    if (coprime[exponent] != 0)
                    {
                        count++;
                        sum += value;
                    }
                }
                if (count != (long)parameters.Count || value != 1)
                    throw new InvalidOperationException($"Неверный результат для n = {modulus}.");
                rootCount += count;
                rootSum += sum;
            }

            if (modulus % 10_000 == 0 || modulus == maximum)
                progress?.Invoke(modulus, rootCount);
        }
        return new RangeResult(maximum - 1, withRoots, rootCount, rootSum);
    }

    private static Parameters Analyze(BigInteger modulus, CancellationToken token)
    {
        if (modulus < 2)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль n должен быть не меньше 2.");

        var factors = IntegerMath.Factorize(modulus, token);
        BigInteger order = IntegerMath.Totient(modulus, factors);

        bool cyclic = modulus == 2 || modulus == 4
            || (factors.Count == 1 && factors[0].Prime != 2)
            || (factors.Count == 2 && factors[0].Prime == 2 && factors[0].Exponent == 1);
        if (!cyclic)
            return new Parameters(modulus, order, null, 0, []);

        var orderFactors = IntegerMath.Factorize(order, token);
        BigInteger count = IntegerMath.Totient(order, orderFactors);
        for (BigInteger candidate = modulus == 2 ? 1 : 2; candidate < modulus; candidate++)
        {
            token.ThrowIfCancellationRequested();
            if (IntegerMath.Gcd(candidate, modulus) != 1)
                continue;

            bool generator = true;
            foreach (var factor in orderFactors)
            {
                if (IntegerMath.ModPow(candidate, order / factor.Prime, modulus, token) == 1)
                {
                    generator = false;
                    break;
                }
            }
            if (generator)
                return new Parameters(modulus, order, candidate, count, orderFactors);
        }

        throw new InvalidOperationException("Не удалось найти первообразный корень для циклической группы.");
    }

    private static IEnumerable<BigInteger> Enumerate(Parameters parameters, CancellationToken token)
    {
        if (parameters.Generator is not BigInteger generator)
            yield break;

        if (parameters.Modulus <= 100_000)
        {
            int order = (int)parameters.Order;
            var coprime = new byte[order + 1];
            MarkCoprime(coprime, parameters.OrderFactors);
            long power = 1, g = (long)generator, modulus = (long)parameters.Modulus;
            for (int exponent = 1; exponent <= order; exponent++)
            {
                if ((exponent & 4095) == 0)
                    token.ThrowIfCancellationRequested();
                power = power * g % modulus;
                if (coprime[exponent] != 0)
                    yield return power;
            }
            yield break;
        }

        BigInteger value = 1;
        for (BigInteger exponent = 1; exponent <= parameters.Order; exponent++)
        {
            token.ThrowIfCancellationRequested();
            value = value * generator % parameters.Modulus;
            if (IntegerMath.Gcd(exponent, parameters.Order) == 1)
                yield return value;
        }
    }

    private static void MarkCoprime(Span<byte> coprime, IReadOnlyList<PrimePower> factors)
    {
        coprime[1..].Fill(1);
        foreach (var factor in factors)
        {
            int prime = (int)factor.Prime;
            for (int exponent = prime; exponent < coprime.Length; exponent += prime)
                coprime[exponent] = 0;
        }
    }
}
