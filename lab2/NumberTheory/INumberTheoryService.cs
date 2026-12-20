using System.Numerics;

namespace Lab2.NumberTheory;

public interface INumberTheoryService
{
    BigInteger Gcd(BigInteger a, BigInteger b);
    BezoutResult ExtendedGcd(BigInteger a, BigInteger b);
    BigInteger BinaryGcd(BigInteger a, BigInteger b);
    BigInteger Lcm(BigInteger a, BigInteger b);
    BigInteger ModInverse(BigInteger a, BigInteger modulus);
    BigInteger ModPow(BigInteger value, BigInteger exponent, BigInteger modulus);
    int LegendreSymbol(BigInteger a, BigInteger oddPrime);
    int JacobiSymbol(BigInteger a, BigInteger oddModulus);
    IReadOnlyList<PrimePower> Factorize(BigInteger positiveValue);
    BigInteger TotientByDefinition(BigInteger positiveValue);
    BigInteger TotientByFactorization(BigInteger positiveValue);
    FourierTotientResult TotientByFourier(int positiveValue);
    BigInteger Carmichael(BigInteger positiveValue);
}
