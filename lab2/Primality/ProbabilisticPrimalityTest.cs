using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Randomness;

namespace Lab2.Primality;

public abstract class ProbabilisticPrimalityTest : IPrimalityTest
{
    protected INumberTheoryService Numbers { get; }
    protected BigIntegerSampler Sampler { get; }
    protected abstract double? SingleRoundErrorBound { get; }

    protected ProbabilisticPrimalityTest(INumberTheoryService numbers, IRandomSource randomSource)
    {
        Numbers = numbers ?? throw new ArgumentNullException(nameof(numbers));
        Sampler = new BigIntegerSampler(randomSource);
    }

    public PrimalityTestResult Check(BigInteger candidate, double minimumProbability) =>
        Check(candidate, minimumProbability, CancellationToken.None);

    public PrimalityTestResult Check(BigInteger candidate, double minimumProbability, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateConfidence(minimumProbability);
        if (candidate < 2)
            return new(false, 0, minimumProbability, 0, null);
        if (candidate == 2 || candidate == 3)
            return new(true, 0, minimumProbability, 0, null);
        if (candidate.IsEven)
            return new(false, 0, minimumProbability, 0, 2);

        var bound = SingleRoundErrorBound;
        var schedulingFactor = bound ?? 0.5;
        var targetError = 1 - minimumProbability;
        var runningBound = 1.0;
        var rounds = 0;
        do { runningBound *= schedulingFactor; rounds++; }
        while (runningBound > targetError);

        var context = Prepare(candidate);
        for (var i = 0; i < rounds; i++)
        {
            var basis = Sampler.Next(2, candidate - 1, cancellationToken);
            if (Numbers.Gcd(basis, candidate) != 1 || !PassesIteration(candidate, basis, context))
                return new(false, i + 1, minimumProbability, 0, basis);
        }
        return new(true, rounds, minimumProbability, bound.HasValue ? runningBound : null, null);
    }

    public static void ValidateConfidence(double value)
    {
        if (!double.IsFinite(value) || value < 0.5 || value >= 1)
            throw new ArgumentOutOfRangeException(nameof(value), "Ожидается конечное число из [0.5, 1).");
    }

    protected virtual object? Prepare(BigInteger candidate) => null;
    protected abstract bool PassesIteration(BigInteger candidate, BigInteger basis, object? context);
}
