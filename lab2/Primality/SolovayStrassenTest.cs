using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Randomness;

namespace Lab2.Primality;

public sealed class SolovayStrassenTest(INumberTheoryService numbers, IRandomSource randomSource)
    : ProbabilisticPrimalityTest(numbers, randomSource)
{
    protected override double? SingleRoundErrorBound => 0.5;
    protected override bool PassesIteration(BigInteger candidate, BigInteger basis, object? context)
    {
        var jacobi = Numbers.JacobiSymbol(basis, candidate);
        if (jacobi == 0) return false;

        var modPow = Numbers.ModPow(basis, (candidate - 1) / 2, candidate);
        return modPow == (jacobi + candidate) % candidate;
    }
}
