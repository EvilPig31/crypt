using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Randomness;

namespace Lab2.Primality;

public sealed class FermatTest(INumberTheoryService numbers, IRandomSource randomSource)
    : ProbabilisticPrimalityTest(numbers, randomSource)
{
    protected override double? SingleRoundErrorBound => null;
    protected override bool PassesIteration(BigInteger candidate, BigInteger basis, object? context)
    {
        return Numbers.ModPow(basis, candidate - 1, candidate) == 1;
    }
}
