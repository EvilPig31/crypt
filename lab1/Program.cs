using System.Globalization;
using System.Numerics;
using System.Text;

namespace Lab1;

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
            CancellationToken token = cancellation.Token;
            if (args.Length == 0)
            {
                await Demonstration.RunAsync([], token);
                return 0;
            }
            switch (args[0].ToLowerInvariant())
            {
                case "help" or "--help" or "-h" when args.Length == 1:
                    WriteHelp();
                    break;
                case "demo":
                    await Demonstration.RunAsync(args[1..], token);
                    break;
                case "permute":
                    Permute(args);
                    break;
                case "block":
                    TransformBlock(args);
                    break;
                case "encrypt":
                case "decrypt":
                    await TransformAsync(args, file: false, token);
                    break;
                case "encrypt-file":
                case "decrypt-file":
                    await TransformAsync(args, file: true, token);
                    break;
                default:
                    throw new ArgumentException("Неизвестная команда. Используйте --help.");
            }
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Ошибка работы с файлом или потоком. {ex.Message}");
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

    private static async Task TransformAsync(string[] args, bool file, CancellationToken token)
    {
        int mandatory = file ? 7 : 6;
        if (args.Length < mandatory || args.Length > mandatory + 2)
            throw new ArgumentException("Неверное число аргументов. Используйте --help.");

        var createCipher = ParseAlgorithm(args[1]);
        var mode = ParseName<CipherMode>(args[2], "Режим шифрования");
        var padding = ParseName<PaddingMode>(args[3], "Набивка");
        byte[] key = ParseHex(args[4], "Ключ");
        byte[]? iv = args.Length > mandatory && args[mandatory] != "-"
            ? ParseHex(args[mandatory], "IV") : null;
        object[] extra = [];
        if (args.Length == mandatory + 2)
        {
            if (!BigInteger.TryParse(args[mandatory + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var delta))
                throw new ArgumentException("Дельта должна быть положительным десятичным целым числом.");
            extra = [delta];
        }
        if (mode == CipherMode.RandomDelta && (iv is null || extra.Length == 0))
            throw new ArgumentException("Для Random Delta в командной строке необходимо указать IV и дельту.");

        var context = new CipherContext(createCipher, key, mode, padding, iv, extra);
        bool decrypting = args[0].StartsWith("decrypt", StringComparison.OrdinalIgnoreCase);
        if (file)
        {
            var progress = FileProgress(decrypting ? "Расшифрование" : "Шифрование");
            if (decrypting)
                await context.DecryptAsync(args[5], args[6], token, progress);
            else
                await context.EncryptAsync(args[5], args[6], token, progress);
            Console.WriteLine($"Результат сохранён в {Path.GetFullPath(args[6])}");
        }
        else
        {
            byte[] data = ParseHex(args[5], "Данные", allowEmpty: true);
            byte[] result = decrypting
                ? await context.DecryptAsync(data, token)
                : await context.EncryptAsync(data, token);
            Console.WriteLine(Convert.ToHexString(result));
        }
    }

    internal static Action<long, long>? FileProgress(string operation)
    {
        if (Console.IsOutputRedirected)
            return null;

        int previousPercent = -1;
        return (done, total) =>
        {
            if (total <= 1024 * 1024)
                return;
            int percent = (int)(100.0 * done / total);
            if (previousPercent == percent)
                return;

            previousPercent = percent;
            Console.Write($"\r  {operation} {percent,3}% ({done:N0} из {total:N0} байт)");
            if (done == total)
                Console.WriteLine();
        };
    }

    private static void TransformBlock(string[] args)
    {
        if (args.Length != 5 || args[1].ToLowerInvariant() is not ("encrypt" or "decrypt"))
            throw new ArgumentException("Формат команды: block <encrypt|decrypt> <des|tripledes|deal> <key-hex> <block-hex>.");
        var cipher = ParseAlgorithm(args[2])();
        cipher.SetKey(ParseHex(args[3], "Ключ"));
        byte[] data = ParseHex(args[4], "Блок");
        byte[] result = args[1].Equals("decrypt", StringComparison.OrdinalIgnoreCase)
            ? cipher.DecryptBlock(data) : cipher.EncryptBlock(data);
        Console.WriteLine(Convert.ToHexString(result));
    }

    private static void Permute(string[] args)
    {
        if (args.Length != 5)
            throw new ArgumentException("Формат команды: permute <hex> <msb|lsb> <0|1> <индексы через запятую>.");
        byte[] value = ParseHex(args[1], "Значение", allowEmpty: true);
        BitOrder order = args[2].ToLowerInvariant() switch
        {
            "msb" => BitOrder.MostSignificantFirst,
            "lsb" => BitOrder.LeastSignificantFirst,
            _ => throw new ArgumentException("Порядок битов задаётся как msb или lsb.")
        };
        int first = args[3] switch
        {
            "0" => 0,
            "1" => 1,
            _ => throw new ArgumentException("Начальный индекс должен быть 0 или 1.")
        };
        string[] fields = args[4] == "-" ? [] : args[4].Split(',');
        int[] rule = new int[fields.Length];
        for (int i = 0; i < fields.Length; i++)
        {
            if (!int.TryParse(fields[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out rule[i]))
                throw new ArgumentException($"Элемент {i + 1} в правиле перестановки должен быть целым числом.");
        }
        Console.WriteLine(Convert.ToHexString(BitPermutation.Apply(value, rule, order, first)));
    }

    private static Func<IBlockCipher> ParseAlgorithm(string value) => value.ToLowerInvariant() switch
    {
        "des" => static () => new DesCipher(),
        "tripledes" or "3des" => static () => new TripleDesCipher(),
        "deal" => static () => new DealCipher(),
        _ => throw new ArgumentException("Алгоритм должен быть DES, TripleDES или DEAL.")
    };

    private static T ParseName<T>(string value, string label) where T : struct, Enum
    {
        string[] names = Enum.GetNames<T>();
        foreach (string name in names)
        {
            if (name.Equals(value, StringComparison.OrdinalIgnoreCase))
                return Enum.Parse<T>(name);
        }
        throw new ArgumentException($"{label}. Допустимые значения: {string.Join(", ", names)}.");
    }

    private static byte[] ParseHex(string value, string label, bool allowEmpty = false)
    {
        if (allowEmpty && (value == "-" || value.Length == 0))
            return [];
        if (value.Length == 0 || value.Length % 2 != 0)
            throw new FormatException($"{label}. Введите по две шестнадцатеричные цифры на каждый байт.");
        try
        {
            return Convert.FromHexString(value);
        }
        catch (FormatException)
        {
            throw new FormatException($"{label}. Допустимы только цифры 0–9 и буквы A–F.");
        }
    }

    private static void WriteHelp() => Console.WriteLine("""
        DES, TripleDES и DEAL

        demo [файл ...]   Демонстрация с файлами из папки Files, также запускается без аргументов.
        permute <hex> <msb|lsb> <0|1> <индексы через запятую>
        block <encrypt|decrypt> <des|tripledes|deal> <ключ-hex> <блок-hex>
        encrypt|decrypt <des|tripledes|deal> <режим> <набивка> <ключ-hex> <данные-hex> [IV-hex|-] [дельта]
        encrypt-file|decrypt-file <des|tripledes|deal> <режим> <набивка> <ключ-hex> <вход> <выход> [IV-hex|-] [дельта]

        Режимы     ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta
        Набивка    Zeros, AnsiX923, Pkcs7, Iso10126
        Ключи      DES 8 байт, TripleDES 16 или 24 байта, DEAL 16, 24 или 32 байта
        IV         DES и TripleDES 8 байт, DEAL 16 байт. ECB без IV. Для RandomDelta укажите IV и дельту.
        Дельта     Ненулевое десятичное число, помещающееся в блок (только RandomDelta).
        Zeros      При расшифровании удаляются все конечные нулевые байты.
        Данные     Дефис вместо hex означает пустой массив.
        Биты       msb начинает отсчёт с первого байта, lsb — с последнего.
        """);
}
