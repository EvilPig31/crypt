using System.Numerics;

namespace Lab4;

public sealed class GaloisFieldService
{
    public const byte StandardModulus = 0x1B;
    private static readonly bool[] Irreducible = BuildModuli();

    public byte Add(byte left, byte right) => (byte)(left ^ right);

    public byte Multiply(byte left, byte right, byte modulus)
    {
        ValidateModulus(modulus);
        return MultiplyCore(left, right, modulus);
    }

    public byte Inverse(byte value, byte modulus)
    {
        ValidateModulus(modulus);
        if (value == 0)
            throw new ArgumentException("Нулевой элемент не имеет обратного.", nameof(value));

        byte result = 1;
        byte power = value;
        int exponent = 254;
        while (exponent != 0)
        {
            if ((exponent & 1) != 0)
                result = MultiplyCore(result, power, modulus);
            power = MultiplyCore(power, power, modulus);
            exponent >>= 1;
        }
        return result;
    }

    public bool IsIrreducible(byte modulus) => Irreducible[modulus];

    public IReadOnlyList<byte> GetIrreducibleModuli()
    {
        var result = new List<byte>();
        for (int modulus = 0; modulus < Irreducible.Length; modulus++)
        {
            if (Irreducible[modulus])
                result.Add((byte)modulus);
        }
        return result;
    }

    public IReadOnlyList<BigInteger> Factorize(BigInteger polynomial, CancellationToken token = default) =>
        BinaryPolynomial.Factorize(polynomial, token);

    internal void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
            throw new ArgumentException($"Полином 0x{0x100 | modulus:X3} приводим над GF(2).", nameof(modulus));
    }

    private static byte MultiplyCore(byte left, byte right, byte modulus)
    {
        int a = left, b = right, result = 0;
        int reduction = 0x100 | modulus;
        while (b != 0)
        {
            if ((b & 1) != 0)
                result ^= a;
            a <<= 1;
            if ((a & 0x100) != 0)
                a ^= reduction;
            b >>= 1;
        }
        return (byte)result;
    }

    private static bool[] BuildModuli()
    {
        var result = new bool[256];
        for (int i = 0; i < result.Length; i++)
        {
            int polynomial = 0x100 | i;
            bool irreducible = true;
            for (int divisor = 2; divisor < 32; divisor++)
            {
                if (BinaryPolynomial.Remainder(polynomial, divisor).IsZero)
                {
                    irreducible = false;
                    break;
                }
            }
            result[i] = irreducible;
        }
        return result;
    }
}
