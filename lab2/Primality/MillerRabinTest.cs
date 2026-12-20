using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Randomness;

namespace Lab2.Primality;

public sealed class MillerRabinTest(INumberTheoryService numbers, IRandomSource randomSource)
    : ProbabilisticPrimalityTest(numbers, randomSource)
{
    protected override double? SingleRoundErrorBound => 0.25;
    protected override object Prepare(BigInteger candidate)
    {
        var d = candidate - 1;
        var s = 0;
        while (d % 2 == 0)
        {
            d /= 2;
            s++;
        }
        return (d, s);
    }
    protected override bool PassesIteration(BigInteger candidate, BigInteger basis, object? context)
    {
        var (d, s) = ((BigInteger, int))context!;
        var x = Numbers.ModPow(basis, d, candidate);
        if (x == 1 || x == candidate - 1) return true;

        for (var r = 1; r < s; r++)
        {
            x = Numbers.ModPow(x, 2, candidate);
            if (x == candidate - 1) return true;
        }

        return false;
    }
}
