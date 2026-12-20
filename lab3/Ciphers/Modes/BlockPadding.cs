using System.Security.Cryptography;

namespace Lab3;

public enum PaddingMode
{
    Zeros,
    AnsiX923,
    Pkcs7,
    Iso10126
}

internal static class BlockPadding
{
    internal static int Length(long dataLength, int blockSize, PaddingMode mode)
    {
        int missing = blockSize - (int)(dataLength % blockSize);
        return mode == PaddingMode.Zeros && dataLength != 0 && missing == blockSize ? 0 : missing;
    }

    internal static void Write(Span<byte> padding, PaddingMode mode)
    {
        switch (mode)
        {
            case PaddingMode.Zeros:
                padding.Clear();
                break;
            case PaddingMode.AnsiX923:
                padding[..^1].Clear();
                padding[^1] = (byte)padding.Length;
                break;
            case PaddingMode.Pkcs7:
                padding.Fill((byte)padding.Length);
                break;
            case PaddingMode.Iso10126:
                RandomNumberGenerator.Fill(padding[..^1]);
                padding[^1] = (byte)padding.Length;
                break;
        }
    }

    internal static int Read(ReadOnlySpan<byte> lastBlock, PaddingMode mode)
    {
        if (mode == PaddingMode.Zeros)
        {
            int end = lastBlock.Length;
            while (end > 0 && lastBlock[end - 1] == 0)
                end--;
            return lastBlock.Length - end;
        }

        int count = lastBlock[^1];
        if (count == 0 || count > lastBlock.Length)
            throw InvalidPadding();

        ReadOnlySpan<byte> padding = lastBlock[^count..];
        if (mode == PaddingMode.AnsiX923)
            padding = padding[..^1];

        byte expected = mode == PaddingMode.Pkcs7 ? (byte)count : (byte)0;
        if (mode != PaddingMode.Iso10126)
        {
            foreach (byte value in padding)
            {
                if (value != expected)
                    throw InvalidPadding();
            }
        }
        return count;
    }

    private static InvalidDataException InvalidPadding() =>
        new("Неверная набивка. Проверьте целостность данных и параметры расшифрования.");
}
