using System.Numerics;
using Lab2.Numerics;
using Lab2.Primality;
using Lab2.Randomness;

namespace Lab2.NumberTheory;

public sealed class NumberTheoryService : INumberTheoryService
{
    public BigInteger Gcd(BigInteger a, BigInteger b)
    {
        a = a < 0 ? -a : a;
        b = b < 0 ? -b : b;
        while (b > 0)
        {
            var tmp = a;
            a = b;
            b = tmp % b;
        }
        return a;
    }
    public BezoutResult ExtendedGcd(BigInteger a, BigInteger b)
    {
        var oldR = a < 0 ? -a : a;
        BigInteger oldX = a < 0 ? -1 : 1;
        BigInteger oldY = 0;
        var r = b < 0 ? -b : b;
        BigInteger x = 0;
        BigInteger y = b < 0 ? -1 : 1;
        while (r != 0)
        {
            var q = oldR / r;
            var nextX = oldX - q * x;
            var nextY = oldY - q * y;
            var nextR = oldR - q * r;

            oldR = r;
            oldX = x;
            oldY = y;

            r = nextR;
            x = nextX;
            y = nextY;
        }

        return new BezoutResult(oldR, oldX, oldY);
    }
    public BigInteger BinaryGcd(BigInteger a, BigInteger b)
    {
        a = a < 0 ? -a : a;
        b = b < 0 ? -b : b;
        if (a == 0) return b;
        if (b == 0) return a;

        BigInteger factor = 1;
        while (a != b)
        {
            if (a % 2 == 0 && b % 2 == 0)
            {
                factor *= 2;
                a /= 2;
                b /= 2;
                continue;
            }
            if (a % 2 == 0)
            {
                a /= 2;
                continue;
            }
            if (b % 2 == 0)
            {
                b /= 2;
                continue;
            }

            if (b > a)
            {
                b -= a;
            }
            else
            {
                a -= b;
            }
        }
        return a * factor;
    }
    public BigInteger Lcm(BigInteger a, BigInteger b)
    {
        if (a == 0 || b == 0) return 0;

        var gccd = Gcd(a, b);
        a = a < 0 ? -a : a;
        b = b < 0 ? -b : b;
        a /= gccd;
        a *= b;

        return a;
    }
    public BigInteger ModInverse(BigInteger a, BigInteger modulus)
    {
        if (modulus <= 1)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть больше 1.");


        var results = ExtendedGcd(a, modulus);

        if (results.Gcd != 1)
            throw new ArgumentException("Обратный элемент не существует: НОД не равен 1.", nameof(a));


        return IntegerMath.Mod(results.X, modulus);
    }
    public BigInteger ModPow(BigInteger value, BigInteger exponent, BigInteger modulus)
    {
        if (modulus < 1)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть больше 0.");

        if (exponent < 0)
            throw new ArgumentOutOfRangeException(nameof(exponent), "Степень должна быть неотрицательной.");

        value = IntegerMath.Mod(value, modulus);

        BigInteger res = 1 % modulus;

        while (exponent > 0)
        {
            if (exponent % 2 == 1)
                res = res * value % modulus;

            exponent /= 2;
            value = value * value % modulus;
        }

        return res;

    }
    public int LegendreSymbol(BigInteger a, BigInteger oddPrime)
    {
        if (oddPrime <= 2 || oddPrime.IsEven)
            throw new ArgumentOutOfRangeException(nameof(oddPrime), "Знаменатель должен быть нечётным простым числом больше 2.");

        var primalityTest = new MillerRabinTest(this, new SystemRandomSource());
        if (!primalityTest.Check(oddPrime, 0.9999999999999999).IsProbablyPrime)
            throw new ArgumentException("Знаменатель должен быть простым числом.", nameof(oddPrime));

        var remainder = ModPow(a, (oddPrime - 1) / 2, oddPrime);
        if (remainder == 0) return 0;
        if (remainder == 1) return 1;
        if (remainder == oddPrime - 1) return -1;

        throw new ArgumentException("Нарушено предусловие: знаменатель должен быть простым.", nameof(oddPrime));
    }
    public int JacobiSymbol(BigInteger a, BigInteger oddModulus)
    {
        if (oddModulus < 1 || oddModulus % 2 == 0)
            throw new ArgumentOutOfRangeException(nameof(oddModulus), "Модуль должен быть больше 0 и нечётным.");

        a = IntegerMath.Mod(a, oddModulus);

        int sign = 1;

        while (a != 0)
        {
            while (a % 2 == 0)
            {
                a /= 2;

                if (oddModulus % 8 == 3 || oddModulus % 8 == 5) sign *= -1;
            }
            if (a % 4 == 3 && oddModulus % 4 == 3) sign *= -1;

            var tmp = a;
            a = oddModulus % tmp;
            oddModulus = tmp;



        }
        return oddModulus == 1 ? sign : 0;
    }
    public IReadOnlyList<PrimePower> Factorize(BigInteger positiveValue)
    {
        if (positiveValue < 1)
            throw new ArgumentOutOfRangeException(nameof(positiveValue), "Значение должно быть положительным.");

        var result = new List<PrimePower>();

        for (BigInteger i = 2; i * i <= positiveValue; i++)
        {
            if (positiveValue % i == 0)
            {
                int power = 0;
                while (positiveValue % i == 0)
                {
                    positiveValue /= i;
                    power++;
                }
                result.Add(new PrimePower(i, power));
            }
        }

        if (positiveValue > 1)
        {
            result.Add(new PrimePower(positiveValue, 1));
        }

        return result;
    }
    public BigInteger TotientByDefinition(BigInteger positiveValue)
    {
        if (positiveValue < 1)
            throw new ArgumentOutOfRangeException(nameof(positiveValue), "Значение должно быть положительным.");

        BigInteger count = 0;
        for (BigInteger i = 1; i <= positiveValue; i++)
        {
            if (Gcd(i, positiveValue) == 1)
                count++;

        }
        return count;
    }
    public BigInteger TotientByFactorization(BigInteger positiveValue)
    {
        if (positiveValue < 1)
            throw new ArgumentOutOfRangeException(nameof(positiveValue), "Значение должно быть положительным.");

        var factors = Factorize(positiveValue);
        BigInteger result = positiveValue;

        foreach (var factor in factors)
            result -= result / factor.Prime;


        return result;
    }
    public FourierTotientResult TotientByFourier(int positiveValue)
    {
        if (positiveValue < 1)
            throw new ArgumentOutOfRangeException(nameof(positiveValue), "Значение должно быть положительным.");

        double sum = 0;
        double correction = 0;
        for (long k = 1; k <= positiveValue; k++)
        {
            var angle = 2.0 * Math.PI * k / positiveValue;
            var cos = ElementaryRealMath.Cos(angle);
            var value = cos * (double)Gcd(k, positiveValue);

            var adjusted = value - correction;
            var nextSum = sum + adjusted;
            correction = nextSum - sum - adjusted;
            sum = nextSum;
        }

        var nearest = (long)(sum + 0.5);
        var residual = sum - nearest;
        if (residual < 0) residual = -residual;
        if (residual > 1e-8)
            throw new ArithmeticException("Сумма Фурье недостаточно близка к целому.");

        return new FourierTotientResult(sum, new BigInteger(nearest), residual);
    }
    public BigInteger Carmichael(BigInteger positiveValue)
    {
        if (positiveValue < 1)
            throw new ArgumentOutOfRangeException(nameof(positiveValue), "Значение должно быть положительным.");

        var factors = Factorize(positiveValue);
        BigInteger result = 1;

        foreach (var factor in factors)
        {
            BigInteger prime = factor.Prime;
            int power = factor.Exponent;

            BigInteger cur;

            if (prime == 2 && power >= 3)
                cur = BigInteger.One << (power - 2);
            else
                cur = (prime - 1) * BigInteger.Pow(prime, power - 1);

            result = Lcm(result, cur);
        }

        return result;
    }
}
