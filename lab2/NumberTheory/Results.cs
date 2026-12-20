using System.Numerics;

namespace Lab2.NumberTheory;

public readonly record struct BezoutResult(BigInteger Gcd, BigInteger X, BigInteger Y);
public readonly record struct PrimePower(BigInteger Prime, int Exponent);
public readonly record struct FourierTotientResult(
    double Approximation, BigInteger NearestInteger, double Residual);
