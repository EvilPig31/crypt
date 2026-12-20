using System.Globalization;
using System.Numerics;
using System.Text;

namespace Lab4;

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
            Console.InputEncoding = Console.OutputEncoding = new UTF8Encoding(false);
            Console.CancelKeyPress += onCancel;
            CancellationToken token = cancellation.Token;

            if (args.Length == 0 || (args.Length == 1 && args[0].Equals("demo", StringComparison.OrdinalIgnoreCase)))
            {
                await Demonstration.RunAsync(token);
                return 0;
            }

            switch (args[0].ToLowerInvariant())
            {
                case "help" or "--help" or "-h" when args.Length == 1:
                    WriteHelp();
                    break;
                case "roots" when args.Length == 2:
                    ShowRoots(ParseInteger(args[1]), token);
                    break;
                case "roots-all" when args.Length is 1 or 2:
                    int max = args.Length == 1 ? 100_000 : ParseLimit(args[1]);
                    Demonstration.ShowRange(max, token);
                    break;
                case "dh" when args.Length is >= 1 and <= 3:
                    string algorithm = args.Length < 2 ? "both" : args[1];
                    string? message = args.Length < 3 ? null : args[2];
                    if (algorithm.Equals("both", StringComparison.OrdinalIgnoreCase))
                    {
                        await ProcessExchange.DemonstrateAsync(SessionCipher.Des, message, token);
                        await ProcessExchange.DemonstrateAsync(SessionCipher.Rijndael, message, token);
                    }
                    else
                        await ProcessExchange.DemonstrateAsync(ParseCipher(algorithm), message, token);
                    break;
                case "peer" when args.Length == 2:
                    await ProcessExchange.RunPeerAsync(ParseCipher(args[1]), token);
                    break;
                default:
                    throw new ArgumentException("Неизвестная команда или неверное число аргументов. Используйте --help.");
            }
            return 0;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Операция отменена.");
            return 130;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidDataException or ArithmeticException)
        {
            Console.Error.WriteLine($"Ошибка данных или параметров. {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException)
        {
            Console.Error.WriteLine($"Ошибка обмена с процессом. {ex.Message}");
            return 1;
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

    private static BigInteger ParseInteger(string text)
    {
        if (!BigInteger.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
            throw new FormatException("Введите десятичное целое число.");
        return value;
    }

    private static int ParseLimit(string text)
    {
        BigInteger value = ParseInteger(text);
        if (value < 2 || value > 100_000)
            throw new ArgumentOutOfRangeException(nameof(text), "Укажите верхнюю границу от 2 до 100000.");
        return (int)value;
    }

    private static SessionCipher ParseCipher(string text) => text.ToLowerInvariant() switch
    {
        "des" => SessionCipher.Des,
        "rijndael" => SessionCipher.Rijndael,
        _ => throw new ArgumentException("Укажите DES или Rijndael.")
    };

    private static void ShowRoots(BigInteger modulus, CancellationToken token)
    {
        var service = new PrimitiveRootService();
        PrimitiveRootResult result = service.FindAll(modulus, token);
        Console.WriteLine($"n = {modulus}, φ(n) = {result.Totient}, количество корней = {result.Count}");
        if (result.Generator is null)
        {
            Console.WriteLine("Первообразных корней нет.");
            return;
        }

        Console.WriteLine($"Первый корень   {result.Generator}");
        var line = new StringBuilder();
        BigInteger count = 0;
        foreach (BigInteger root in result.Roots)
        {
            line.Append(root).Append(' ');
            count++;
            if (line.Length >= 4096)
            {
                Console.Write(line);
                line.Clear();
            }
        }
        Console.WriteLine(line);
        if (count != result.Count)
            throw new InvalidOperationException("Количество полученных корней не совпало с ожидаемым.");
    }

    private static void WriteHelp() => Console.WriteLine("""
        Лабораторная №4. Первообразные корни и Диффи–Хеллман

        demo                   Демонстрация всех заданий, также запускается без аргументов.
        roots <n>              Все первообразные корни по модулю n, n >= 2.
        roots-all [граница]    Вычисление всех корней для модулей от 2 до 100000.
        dh [des|rijndael|both] [сообщение]   Обмен ключом между двумя процессами.
        """);
}
