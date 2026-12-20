using System.Numerics;
using Lab2.NumberTheory;

namespace Lab2.Rsa;

public sealed class RsaBlockCodec(INumberTheoryService numbers)
{
    public INumberTheoryService Numbers { get; } = numbers ?? throw new ArgumentNullException(nameof(numbers));

    internal static (int Plain, int Cipher) GetWidths(BigInteger modulus, BigInteger exponent)
    {
        if (modulus <= 1 || exponent <= 0)
            throw new ArgumentException("Нужны модуль больше единицы и положительная экспонента.");
        var plain = checked((int)((modulus.GetBitLength() - 1) / 8));
        if (plain == 0)
            throw new InvalidOperationException("Модуль слишком мал для байтового блока.");
        return (plain, modulus.GetByteCount(isUnsigned: true));
    }

    private static void WriteBlock(BigInteger value, Span<byte> destination)
    {
        var length = value.GetByteCount(isUnsigned: true);
        if (length > destination.Length)
            throw new ArgumentException("Представитель превышает указанную ширину блока.");
        value.TryWriteBytes(destination[^length..], out _, isUnsigned: true, isBigEndian: true);
    }

    public RsaCiphertext Encrypt(ReadOnlySpan<byte> plaintext, RsaPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var (k, c) = GetWidths(key.Modulus, key.Exponent);
        var blocks = plaintext.IsEmpty ? 0 : 1 + (plaintext.Length - 1) / k;
        var data = new byte[checked(blocks * c)];
        var originalLength = plaintext.Length;
        for (var offset = 0; offset < data.Length; offset += c)
        {
            var width = Math.Min(k, plaintext.Length);
            var message = new BigInteger(plaintext[..width], isUnsigned: true, isBigEndian: true);
            WriteBlock(Numbers.ModPow(message, key.Exponent, key.Modulus), data.AsSpan(offset, c));
            plaintext = plaintext[width..];
        }
        return new(originalLength, k, c, data);
    }

    public byte[] Decrypt(RsaCiphertext ciphertext, RsaPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(ciphertext);
        var (k, c) = GetWidths(key.Modulus, key.Exponent);
        if (ciphertext.PlainBlockSize != k || ciphertext.CipherBlockSize != c ||
            ciphertext.OriginalLength < 0 || ciphertext.OriginalLength > Array.MaxLength || ciphertext.Data is null)
            throw new ArgumentException("Некорректный заголовок RSA.", nameof(ciphertext));

        var length = (int)ciphertext.OriginalLength;
        var blocks = length == 0 ? 0 : 1 + (length - 1) / k;
        if ((long)blocks * c != ciphertext.Data.Length)
            throw new ArgumentException("Длина шифртекста не соответствует заголовку.", nameof(ciphertext));

        var plaintext = new byte[length];
        for (var i = 0; i < blocks; i++)
        {
            var value = new BigInteger(ciphertext.Data.AsSpan(i * c, c), isUnsigned: true, isBigEndian: true);
            if (value >= key.Modulus)
                throw new ArgumentException("Шифроблок должен быть меньше модуля.", nameof(ciphertext));
            var offset = i * k;
            var width = Math.Min(k, length - offset);
            WriteBlock(Numbers.ModPow(value, key.Exponent, key.Modulus), plaintext.AsSpan(offset, width));
        }
        return plaintext;
    }
}
