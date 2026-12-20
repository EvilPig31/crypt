using System.Numerics;

namespace Lab2.Numerics;

public static class IntegerMath
{
    public static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        if (modulus <= 0)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть больше 0.");

        var remainder = value % modulus;
        return remainder < 0 ? remainder + modulus : remainder;
    }
    public static BigInteger FloorSqrt(BigInteger value)
    {
        if (value < 0)
            throw new ArgumentOutOfRangeException(nameof(value), "Значение должно быть неотрицательным.");
        if (value < 2) return value;

        BigInteger lower = 0;
        BigInteger upper = value;
        
        while (upper - lower > 1)
        {
            var middle = (lower + upper) / 2;
            if (middle * middle <= value)
                lower = middle;
            else
                upper = middle;
        }
        return lower;
    }

    public static bool IsPerfectSquare(BigInteger value)
    {
        if (value < 0) return false;
        var root = FloorSqrt(value);
        return root * root == value;
    }
}

