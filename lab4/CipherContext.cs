using System.Numerics;
using System.Security.Cryptography;

namespace Lab4;

public sealed class CipherContext
{
    private const int ChunkSize = 64 * 1024;
    private readonly IBlockCipher cipher;
    private readonly byte[]? iv;
    private readonly BigInteger? delta;
    private readonly CipherMode mode;
    private readonly PaddingMode padding;
    private readonly int blockSize;

    public byte[]? Iv => iv is null ? null : (byte[])iv.Clone();
    public BigInteger? Delta => delta;

    public CipherContext(Func<IBlockCipher> createCipher, byte[] key, CipherMode mode,
        PaddingMode padding, byte[]? iv = null, params object[] modeParameters)
    {
        ArgumentNullException.ThrowIfNull(createCipher);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(modeParameters);
        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode), "Неизвестный режим шифрования.");
        if (!Enum.IsDefined(padding))
            throw new ArgumentOutOfRangeException(nameof(padding), "Неизвестный режим набивки.");

        cipher = createCipher() ?? throw new ArgumentException("Не удалось создать блочный шифр.", nameof(createCipher));
        blockSize = cipher.BlockSize;
        if (blockSize is not (8 or 16 or 24 or 32))
            throw new ArgumentException("Контекст поддерживает блоки по 8, 16, 24 или 32 байта.", nameof(createCipher));

        if (mode == CipherMode.Ecb && iv is not null)
            throw new ArgumentException("Режим ECB не использует IV.", nameof(iv));
        if (mode is not (CipherMode.Ecb or CipherMode.RandomDelta) && iv is null)
            throw new ArgumentException($"Для {mode} требуется IV длиной {blockSize} байт.", nameof(iv));
        if (iv is not null && iv.Length != blockSize)
            throw new ArgumentException($"IV должен содержать {blockSize} байт.", nameof(iv));

        this.iv = iv is null
            ? mode == CipherMode.RandomDelta ? RandomNumberGenerator.GetBytes(blockSize) : null
            : (byte[])iv.Clone();
        if (modeParameters.Length != 0)
        {
            if (mode != CipherMode.RandomDelta || modeParameters.Length != 1)
                throw new ArgumentException("Только Random Delta принимает один параметр дельты.", nameof(modeParameters));
            BigInteger requested = modeParameters[0] switch
            {
                BigInteger number => number,
                ulong number => number,
                byte[] bytes when bytes.Length == blockSize => new BigInteger(bytes, isUnsigned: true, isBigEndian: true),
                _ => throw new ArgumentException($"Дельта должна быть целым числом или массивом из {blockSize} байт.", nameof(modeParameters))
            };
            if (requested <= 0 || requested >= (BigInteger.One << (blockSize * 8)))
                throw new ArgumentOutOfRangeException(nameof(modeParameters),
                    $"Дельта должна помещаться в {blockSize} байт и быть больше нуля.");
            delta = requested;
        }
        else if (mode == CipherMode.RandomDelta)
        {
            var bytes = new byte[blockSize];
            do
            {
                RandomNumberGenerator.Fill(bytes);
                delta = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            } while (delta == 0);
        }

        cipher.SetKey((byte[])key.Clone());
        this.mode = mode;
        this.padding = padding;
    }

    public Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        ProcessArrayAsync(data, decrypting: false, cancellationToken);

    public Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        ProcessArrayAsync(data, decrypting: true, cancellationToken);

    public Task<int> EncryptAsync(byte[] data, byte[] destination, CancellationToken cancellationToken = default) =>
        ProcessIntoAsync(data, destination, decrypting: false, cancellationToken);

    public Task<int> DecryptAsync(byte[] data, byte[] destination, CancellationToken cancellationToken = default) =>
        ProcessIntoAsync(data, destination, decrypting: true, cancellationToken);

    public Task EncryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default,
        Action<long, long>? onProgress = null) =>
        ProcessFileAsync(inputPath, outputPath, decrypting: false, cancellationToken, onProgress);

    public Task DecryptAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default,
        Action<long, long>? onProgress = null) =>
        ProcessFileAsync(inputPath, outputPath, decrypting: true, cancellationToken, onProgress);

    private Task<byte[]> ProcessArrayAsync(byte[] data, bool decrypting, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Task.Run(async () =>
        {
            using var input = new MemoryStream(data, writable: false);
            using var output = new MemoryStream();
            await ProcessStreamAsync(input, output, decrypting, token).ConfigureAwait(false);
            return output.ToArray();
        }, token);
    }

    private async Task<int> ProcessIntoAsync(byte[] data, byte[] destination, bool decrypting, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(destination);
        byte[] result = await ProcessArrayAsync(data, decrypting, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (result.Length > destination.Length)
            throw new ArgumentException($"Выходной массив должен вмещать {result.Length} байт.", nameof(destination));
        result.CopyTo(destination, 0);
        return result.Length;
    }

    private async Task ProcessFileAsync(string inputPath, string outputPath, bool decrypting,
        CancellationToken token, Action<long, long>? onProgress)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        string source = Path.GetFullPath(inputPath);
        string destination = Path.GetFullPath(outputPath);
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(source, destination, pathComparison))
            throw new ArgumentException("Входной и выходной файлы должны различаться.");
        if (File.Exists(destination) || Directory.Exists(destination))
            throw new IOException("Выходной путь уже существует. Укажите новый файл.");
        string parent = Path.GetDirectoryName(destination)
            ?? throw new ArgumentException("У выходного файла должен быть родительский каталог.", nameof(outputPath));
        if (!Directory.Exists(parent))
            throw new DirectoryNotFoundException($"Выходной каталог не существует: {parent}");

        token.ThrowIfCancellationRequested();
        string temporary = Path.Combine(parent, $".cryptolab-{Guid.NewGuid():N}.tmp");
        bool temporaryCreated = false;
        try
        {
            await using (var input = new FileStream(source, FileMode.Open, FileAccess.Read,
                FileShare.Read, ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan))
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                temporaryCreated = true;
                await Task.Run(() => ProcessStreamAsync(input, output, decrypting, token, onProgress), token)
                    .ConfigureAwait(false);
                await output.FlushAsync(token).ConfigureAwait(false);
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination);
            temporaryCreated = false;
        }
        finally
        {
            if (temporaryCreated)
            {
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    System.Diagnostics.Trace.TraceWarning("Не удалось удалить временный файл: {0}", ex.Message);
                }
            }
        }
    }

    private async Task ProcessStreamAsync(Stream input, Stream output, bool decrypting, CancellationToken token,
        Action<long, long>? onProgress = null)
    {
        long inputLength = input.Length;
        byte[] state = iv is null ? new byte[blockSize] : (byte[])iv.Clone();
        long remaining = inputLength;
        if (decrypting && (remaining % blockSize != 0 || remaining == 0))
            throw new InvalidDataException("Длина шифротекста не соответствует размеру блока или режиму набивки.");

        var transform = new BlockModeTransform(cipher, mode, state, decrypting, delta);
        int padLength = decrypting ? 0 : BlockPadding.Length(inputLength, blockSize, padding);
        long lastNonZeroPosition = 0;
        bool removeZeros = decrypting && padding == PaddingMode.Zeros;
        int chunkSize = ChunkSize - ChunkSize % blockSize;
        int bufferLength = (int)Math.Min(chunkSize, remaining) + blockSize;
        var inputBuffer = new byte[bufferLength];
        var outputBuffer = new byte[bufferLength];
        do
        {
            int readLength = (int)Math.Min(chunkSize, remaining);
            await input.ReadExactlyAsync(inputBuffer.AsMemory(0, readLength), token).ConfigureAwait(false);
            remaining -= readLength;
            bool lastChunk = remaining == 0;
            int transformLength = readLength;
            if (lastChunk && padLength != 0)
            {
                BlockPadding.Write(inputBuffer.AsSpan(readLength, padLength), padding);
                transformLength += padLength;
            }

            transform.Transform(inputBuffer, outputBuffer, transformLength, token);
            int writeLength = transformLength;
            if (removeZeros)
            {
                int unpaddedLength = transformLength - BlockPadding.Read(outputBuffer.AsSpan(0, transformLength), padding);
                if (unpaddedLength > 0)
                    lastNonZeroPosition = output.Position + unpaddedLength;
            }
            else if (lastChunk && decrypting)
            {
                int paddingLength = BlockPadding.Read(
                    outputBuffer.AsSpan(transformLength - blockSize, blockSize), padding);
                writeLength -= paddingLength;
            }
            await output.WriteAsync(outputBuffer.AsMemory(0, writeLength), token).ConfigureAwait(false);
            onProgress?.Invoke(input.Position, inputLength);
        } while (remaining != 0);
        if (removeZeros)
            output.SetLength(lastNonZeroPosition);
    }
}
