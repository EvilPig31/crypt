using System.Text;
using System.Globalization;
using System.Numerics;
using Lab2.NumberTheory;
using Lab2.Randomness;
using Lab2.Rsa;

namespace Lab2;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler onCancel = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.CancelKeyPress += onCancel;

            if (args.Length == 1 && args[0] is "--help" or "-h" or "help")
            {
                Console.WriteLine("""
                    demo   Запуск демонстрации, также запускается без аргументов.
                    rsa-keygen   Генерация ключевой пары RSA (десятичные числа n, e, d).
                    rsa-encrypt-file <n> <e> <вход> <выход>
                    rsa-decrypt-file <n> <d> <вход> <выход>
                    rsa-file-demo <вход> <шифртекст> <восстановленный файл>
                    """);
                return 0;
            }

            if (args.Length > 0 && args[0].StartsWith("rsa-", StringComparison.Ordinal))
            {
                await RunFileCommandAsync(args, cancellation.Token);
                return 0;
            }
            if (args.Length > 1 || (args.Length == 1 && args[0] != "demo"))
                throw new ArgumentException("Неизвестная команда. Используйте --help.");

            Demonstration.Run(new NumberTheoryService(), new SystemRandomSource());
            return 0;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Операция отменена.");
            return 130;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidDataException)
        {
            Console.Error.WriteLine($"Ошибка данных или параметров. {ex.Message}");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Не удалось завершить операцию. {ex.Message}");
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }

    private static async Task RunFileCommandAsync(string[] args, CancellationToken token)
    {
        var numbers = new NumberTheoryService();
        var codec = new RsaFileCodec(new RsaBlockCodec(numbers));
        switch (args[0])
        {
            case "rsa-keygen" when args.Length == 1:
            {
                var keys = GenerateKeys(numbers, token);
                Console.WriteLine($"n = {keys.PublicKey.Modulus}\ne = {keys.PublicKey.Exponent}\nd = {keys.PrivateKey.Exponent}");
                break;
            }
            case "rsa-encrypt-file" when args.Length == 5:
                await codec.EncryptAsync(args[3], args[4], new(ParsePositive(args[1]), ParsePositive(args[2])), token);
                Console.WriteLine($"Шифртекст сохранён в {Path.GetFullPath(args[4])}");
                break;
            case "rsa-decrypt-file" when args.Length == 5:
                await codec.DecryptAsync(args[3], args[4], new(ParsePositive(args[1]), ParsePositive(args[2])), token);
                Console.WriteLine($"Результат сохранён в {Path.GetFullPath(args[4])}");
                break;
            case "rsa-file-demo" when args.Length == 4:
            {
                string source = Path.GetFullPath(args[1]);
                string encrypted = Path.GetFullPath(args[2]);
                string restored = Path.GetFullPath(args[3]);
                if (!File.Exists(source))
                    throw new FileNotFoundException("Исходный файл не найден.", source);
                var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                if (new[] { source, encrypted, restored }.Distinct(comparer).Count() != 3)
                    throw new ArgumentException("Исходный, зашифрованный и восстановленный файлы должны различаться.");
                if (File.Exists(encrypted) || Directory.Exists(encrypted) || File.Exists(restored) || Directory.Exists(restored))
                    throw new IOException("Выходной путь уже существует.");
                var keys = GenerateKeys(numbers, token);
                await codec.EncryptAsync(source, encrypted, keys.PublicKey, token);
                await codec.DecryptAsync(encrypted, restored, keys.PrivateKey, token);
                await CheckFilesAsync(source, restored, token);
                Console.WriteLine($"Исходный файл ({new FileInfo(source).Length} байт) восстановлен побайтово.");
                break;
            }
            default:
                throw new ArgumentException("Неверная команда или число аргументов. Используйте --help.");
        }
    }

    private static RsaKeyPair GenerateKeys(INumberTheoryService numbers, CancellationToken token)
    {
        var rsa = new RsaService(RsaService.PrimalityTestKind.MillerRabin, 0.999999, 1024,
            numbers, new SystemRandomSource(), new RsaKeyGenerationPolicy(10, 10000));
        return rsa.RegenerateKeys(token);
    }

    private static BigInteger ParsePositive(string argument)
    {
        if (!BigInteger.TryParse(argument, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value <= 0)
            throw new ArgumentException("Параметры ключа RSA должны быть положительными десятичными числами.");
        return value;
    }

    private static async Task CheckFilesAsync(string source, string restored, CancellationToken token)
    {
        await using var left = File.OpenRead(source);
        await using var right = File.OpenRead(restored);
        if (left.Length != right.Length)
            throw new InvalidDataException("Длины файлов различаются.");
        byte[] first = new byte[65536];
        byte[] second = new byte[first.Length];
        long remaining = left.Length;
        while (remaining > 0)
        {
            int count = (int)Math.Min(remaining, first.Length);
            await left.ReadExactlyAsync(first.AsMemory(0, count), token);
            await right.ReadExactlyAsync(second.AsMemory(0, count), token);
            if (!first.AsSpan(0, count).SequenceEqual(second.AsSpan(0, count)))
                throw new InvalidDataException("Содержимое файлов различается.");
            remaining -= count;
        }
    }
}
