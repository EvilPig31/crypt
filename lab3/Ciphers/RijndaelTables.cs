using System.Collections.Concurrent;

namespace Lab3;

internal sealed class RijndaelTables
{
    private static readonly GaloisFieldService Field = new();
    private static readonly ConcurrentDictionary<byte, RijndaelTables> Tables = new();

    private readonly Lazy<byte[]> forward;
    private readonly Lazy<byte[]> inverse;
    private readonly Lazy<byte[][]> multiplication;

    internal byte Modulus { get; }
    internal byte[] Forward => forward.Value;
    internal byte[] Inverse => inverse.Value;
    internal byte[][] Multiplication => multiplication.Value;

    private RijndaelTables(byte modulus)
    {
        Modulus = modulus;
        forward = new Lazy<byte[]>(BuildForward);
        inverse = new Lazy<byte[]>(BuildInverse);
        multiplication = new Lazy<byte[][]>(BuildMultiplication);
    }

    internal static RijndaelTables ForModulus(byte modulus)
    {
        Field.ValidateModulus(modulus);
        return Tables.GetOrAdd(modulus, value => new RijndaelTables(value));
    }

    private byte[] BuildForward()
    {
        var box = new byte[256];
        for (int i = 0; i < box.Length; i++)
        {
            byte value = i == 0 ? (byte)0 : Field.Inverse((byte)i, Modulus);
            box[i] = (byte)(value ^ Rotate(value, 1) ^ Rotate(value, 2) ^ Rotate(value, 3) ^ Rotate(value, 4) ^ 0x63);
        }
        return box;
    }

    private byte[] BuildInverse()
    {
        var box = new byte[256];
        for (int i = 0; i < box.Length; i++)
        {
            byte value = (byte)(Rotate((byte)i, 1) ^ Rotate((byte)i, 3) ^ Rotate((byte)i, 6) ^ 0x05);
            box[i] = value == 0 ? (byte)0 : Field.Inverse(value, Modulus);
        }
        return box;
    }

    private byte[][] BuildMultiplication()
    {
        var result = new byte[15][];
        for (int coefficient = 0; coefficient < result.Length; coefficient++)
        {
            result[coefficient] = new byte[256];
            for (int value = 0; value < 256; value++)
                result[coefficient][value] = Field.Multiply((byte)coefficient, (byte)value, Modulus);
        }
        return result;
    }

    private static byte Rotate(byte value, int count) => (byte)((value << count) | (value >> (8 - count)));
}
