using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Lab4;

internal static class ProcessExchange
{
    private const int MaxLineLength = 4096;

    internal static async Task DemonstrateAsync(SessionCipher cipher, string? text, CancellationToken token)
    {
        byte[] message = text is null
            ? System.Security.Cryptography.RandomNumberGenerator.GetBytes(KeySize(cipher)) : Encoding.UTF8.GetBytes(text);
        if (message.Length is 0 or > 1024)
            throw new ArgumentException("Сообщение должно содержать от 1 до 1024 байт в UTF-8.", nameof(text));
        token.ThrowIfCancellationRequested();

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        CancellationToken exchangeToken = timeout.Token;

        using Process process = StartPeer(cipher);
        Task<string> errors = process.StandardError.ReadToEndAsync();
        try
        {
            var party = new DiffieHellman(exchangeToken);
            await WriteLineAsync(process.StandardInput, PublicLine(party.PublicKey), exchangeToken);
            BigInteger otherPublic = ParsePublic(await ReadLineAsync(process.StandardOutput, exchangeToken));
            byte[] key = party.GetKey(otherPublic, KeySize(cipher), exchangeToken);
            string request;
            try
            {
                request = await EncryptAsync(cipher, key, message, text is not null, exchangeToken);
            }
            finally
            {
                Array.Clear(key);
            }
            await WriteLineAsync(process.StandardInput, request, exchangeToken);
            string reply = await ReadLineAsync(process.StandardOutput, exchangeToken);
            if (!reply.StartsWith("RESTORED ", StringComparison.Ordinal))
                throw new InvalidDataException("Ожидалось расшифрованное сообщение.");
            byte[] restored = Convert.FromHexString(reply[9..]);
            if (!restored.SequenceEqual(message))
                throw new InvalidDataException("Расшифрованное сообщение отличается от исходного.");

            process.StandardInput.Close();
            await process.WaitForExitAsync(exchangeToken);
            if (process.ExitCode != 0)
                throw new InvalidOperationException($"Ошибка второго процесса. {await errors}");

            string name = cipher == SessionCipher.Des ? "DES" : "Rijndael";
            Console.WriteLine($"\n{name} | Процесс A: {Environment.ProcessId}, процесс B: {process.Id}");
            Console.WriteLine($"Открытое значение A (HEX)   {ShortPublicKey(party.PublicKey)}");
            Console.WriteLine($"Открытое значение B (HEX)   {ShortPublicKey(otherPublic)}");
            Console.WriteLine($"Длина ключа   {KeySize(cipher) * 8} бит");
            if (text is not null)
                Console.WriteLine($"Сообщение      {text}");
            Console.WriteLine($"Исходные байты    {Convert.ToHexString(message)}");
            string[] fields = request.Split(' ');
            if (fields.Length == 3)
                Console.WriteLine($"IV               {fields[1]}");
            Console.WriteLine($"Шифротекст        {fields[^1]}");
            Console.WriteLine($"Расшифрованные    {Convert.ToHexString(restored)}");
            Console.WriteLine("Совпадение данных   да");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException("Время ожидания обмена с дочерним процессом истекло.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync();
                }
                catch (InvalidOperationException) when (process.HasExited)
                {
                }
            }
        }
    }

    internal static async Task RunPeerAsync(SessionCipher cipher, CancellationToken token)
    {
        BigInteger otherPublic = ParsePublic(await ReadLineAsync(Console.In, token));
        var party = new DiffieHellman(token);
        byte[] key = party.GetKey(otherPublic, KeySize(cipher), token);
        try
        {
            await WriteLineAsync(Console.Out, PublicLine(party.PublicKey), token);
            string request = await ReadLineAsync(Console.In, token);
            byte[] restored = await DecryptAsync(cipher, key, request, token);
            await WriteLineAsync(Console.Out, $"RESTORED {Convert.ToHexString(restored)}", token);
        }
        finally
        {
            Array.Clear(key);
        }
    }

    private static int KeySize(SessionCipher cipher) => cipher == SessionCipher.Des ? 8 : 16;

    private static IBlockCipher CreateCipher(SessionCipher cipher) => cipher == SessionCipher.Des
        ? new DesCipher() : new RijndaelCipher(16);

    private static async Task<string> EncryptAsync(SessionCipher cipher, byte[] key, byte[] message,
        bool isText, CancellationToken token)
    {
        if (!isText)
        {
            IBlockCipher blockCipher = CreateCipher(cipher);
            blockCipher.SetKey(key);
            return $"BLOCK {Convert.ToHexString(blockCipher.EncryptBlock(message))}";
        }

        byte[] iv = System.Security.Cryptography.RandomNumberGenerator.GetBytes(KeySize(cipher));
        var context = new CipherContext(() => CreateCipher(cipher), key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);
        byte[] encrypted = await context.EncryptAsync(message, token);
        return $"DATA {Convert.ToHexString(iv)} {Convert.ToHexString(encrypted)}";
    }

    private static async Task<byte[]> DecryptAsync(SessionCipher cipher, byte[] key, string request, CancellationToken token)
    {
        string[] parts = request.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts is ["BLOCK", var encryptedBlock])
        {
            IBlockCipher blockCipher = CreateCipher(cipher);
            blockCipher.SetKey(key);
            return blockCipher.DecryptBlock(Convert.FromHexString(encryptedBlock));
        }
        if (parts is ["DATA", var iv, var encrypted])
        {
            var context = new CipherContext(() => CreateCipher(cipher), key, CipherMode.Cbc, PaddingMode.Pkcs7,
                Convert.FromHexString(iv));
            byte[] restored = await context.DecryptAsync(Convert.FromHexString(encrypted), token);
            if (restored.Length is 0 or > 1024)
                throw new InvalidDataException("Неверная длина сообщения.");
            return restored;
        }
        throw new InvalidDataException("Неверный формат зашифрованных данных.");
    }

    private static Process StartPeer(SessionCipher cipher)
    {
        string executable = Environment.ProcessPath
            ?? throw new InvalidOperationException("Не удалось определить путь к исполняемому файлу.");
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true
        };
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            startInfo.ArgumentList.Add(typeof(Program).Assembly.Location);
        startInfo.ArgumentList.Add("peer");
        startInfo.ArgumentList.Add(cipher.ToString());
        return Process.Start(startInfo) ?? throw new InvalidOperationException("Не удалось запустить второй процесс.");
    }

    private static string PublicLine(BigInteger value) => $"PUBLIC {value.ToString(CultureInfo.InvariantCulture)}";

    private static string ShortPublicKey(BigInteger value)
    {
        string hex = Convert.ToHexString(value.ToByteArray(isUnsigned: true, isBigEndian: true));
        return hex.Length > 40 ? $"{hex[..24]}...{hex[^16..]}" : hex;
    }

    private static BigInteger ParsePublic(string line)
    {
        if (!line.StartsWith("PUBLIC ", StringComparison.Ordinal)
            || !BigInteger.TryParse(line.AsSpan(7), NumberStyles.None, CultureInfo.InvariantCulture, out var value))
            throw new InvalidDataException("Ожидалось открытое значение Диффи–Хеллмана.");
        return value;
    }

    private static async Task<string> ReadLineAsync(TextReader reader, CancellationToken token)
    {
        string? line = await reader.ReadLineAsync(token);
        if (line is null)
            throw new EndOfStreamException("Второй процесс закрыл канал обмена.");
        if (line.Length > MaxLineLength)
            throw new InvalidDataException("Слишком длинное сообщение в канале обмена.");
        return line;
    }

    private static async Task WriteLineAsync(TextWriter writer, string line, CancellationToken token)
    {
        await writer.WriteLineAsync(line.AsMemory(), token);
        await writer.FlushAsync(token);
    }
}
