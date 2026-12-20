using System.Buffers.Binary;
using System.Numerics;

namespace Lab2.Rsa;

public sealed class RsaFileCodec(RsaBlockCodec codec)
{
    private const int HeaderSize = 20;
    private const int BatchSize = 64;
    private readonly RsaBlockCodec blocks = codec ?? throw new ArgumentNullException(nameof(codec));

    public Task EncryptAsync(string source, string destination, RsaPublicKey key, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return TransformAsync(source, destination, key.Modulus, key.Exponent, false, token);
    }

    public Task DecryptAsync(string source, string destination, RsaPrivateKey key, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return TransformAsync(source, destination, key.Modulus, key.Exponent, true, token);
    }

    private async Task TransformAsync(string source, string destination, BigInteger modulus,
        BigInteger exponent, bool decrypting, CancellationToken token)
    {
        source = Path.GetFullPath(source);
        destination = Path.GetFullPath(destination);
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        if (comparer.Equals(source, destination))
            throw new ArgumentException("Входной и выходной файлы должны различаться.");
        if (File.Exists(destination) || Directory.Exists(destination))
            throw new IOException("Выходной путь уже существует.");
        if (modulus <= 1 || modulus.IsEven || exponent <= 1 || exponent >= modulus)
            throw new ArgumentException("Нужны нечётный модуль RSA и экспонента от 2 до n-1.");

        var (plainSize, cipherSize) = RsaBlockCodec.GetWidths(modulus, exponent);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".{Guid.NewGuid():N}.tmp");
        bool created = false;
        try
        {
            await using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                created = true;
                byte[] header = new byte[HeaderSize];
                long remaining;
                if (decrypting)
                {
                    if (input.Length < HeaderSize)
                        throw new InvalidDataException("Заголовок RSA отсутствует или повреждён.");
                    await input.ReadExactlyAsync(header, token);
                    remaining = ReadHeader(header, plainSize, cipherSize);
                    long count = BlockCount(remaining, plainSize);
                    long payload = input.Length - HeaderSize;
                    if (payload % cipherSize != 0 || payload / cipherSize != count)
                        throw new InvalidDataException("Длина шифртекста не соответствует заголовку RSA.");
                }
                else
                {
                    remaining = input.Length;
                    "RSA1"u8.CopyTo(header);
                    BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(4), remaining);
                    BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(12), plainSize);
                    BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(16), cipherSize);
                    await output.WriteAsync(header, token);
                }

                var publicKey = new RsaPublicKey(modulus, exponent);
                var privateKey = new RsaPrivateKey(modulus, exponent);
                while (remaining > 0)
                {
                    token.ThrowIfCancellationRequested();
                    int count = (int)Math.Min(BatchSize, BlockCount(remaining, plainSize));
                    int plainLength = (int)Math.Min(remaining, checked(count * plainSize));
                    int cipherLength = checked(count * cipherSize);
                    byte[] buffer = new byte[decrypting ? cipherLength : plainLength];
                    byte[] result = new byte[decrypting ? plainLength : cipherLength];
                    await input.ReadExactlyAsync(buffer, token);

                    try
                    {
                        await Task.Run(() => Parallel.For(0, count, new ParallelOptions { CancellationToken = token }, i =>
                        {
                            int offset = i * plainSize;
                            int width = Math.Min(plainSize, plainLength - offset);
                            if (decrypting)
                            {
                                var block = new RsaCiphertext(width, plainSize, cipherSize,
                                    buffer.AsSpan(i * cipherSize, cipherSize).ToArray());
                                blocks.Decrypt(block, privateKey).CopyTo(result, offset);
                            }
                            else
                            {
                                var block = blocks.Encrypt(buffer.AsSpan(offset, width), publicKey);
                                block.Data.CopyTo(result, i * cipherSize);
                            }
                        }), token);
                    }
                    catch (AggregateException ex) when (ex.Flatten().InnerExceptions.All(error => error is ArgumentException or InvalidDataException))
                    {
                        throw new InvalidDataException(ex.Flatten().InnerExceptions[0].Message, ex);
                    }

                    await output.WriteAsync(result, token);
                    remaining -= plainLength;
                }
                await output.FlushAsync(token);
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination);
        }
        finally
        {
            if (created && File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    private static long ReadHeader(byte[] header, int plainSize, int cipherSize)
    {
        long length = BinaryPrimitives.ReadInt64BigEndian(header.AsSpan(4));
        if (!header.AsSpan(0, 4).SequenceEqual("RSA1"u8) || length < 0 ||
            BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(12)) != plainSize ||
            BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(16)) != cipherSize)
            throw new InvalidDataException("Некорректный заголовок RSA или неподходящий размер ключа.");
        return length;
    }

    private static long BlockCount(long length, int width) => length == 0 ? 0 : 1 + (length - 1) / width;
}
