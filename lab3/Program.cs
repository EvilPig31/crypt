using System.Globalization;
using System.Numerics;
using System.Text;

namespace Lab3;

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
                case "check":
                    await Demonstration.RunChecksAsync(args[1..], token);
                    break;
                case "field":
                    RunField(args, token);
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
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidDataException or ArithmeticException)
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

    private static void RunField(string[] args, CancellationToken token)
    {
        if (args.Length < 2)
            throw new ArgumentException("Укажите операцию поля. Используйте --help.");

        var field = new GaloisFieldService();
        switch (args[1].ToLowerInvariant())
        {
            case "add" when args.Length == 4:
                Console.WriteLine($"{field.Add(ParseByte(args[2]), ParseByte(args[3])):X2}");
                break;
            case "multiply" when args.Length == 5:
                Console.WriteLine($"{field.Multiply(ParseByte(args[2]), ParseByte(args[3]), ParseModulus(args[4])):X2}");
                break;
            case "inverse" when args.Length == 4:
                Console.WriteLine($"{field.Inverse(ParseByte(args[2]), ParseModulus(args[3])):X2}");
                break;
            case "irreducible" when args.Length == 3:
                Console.WriteLine(field.IsIrreducible(ParseModulus(args[2])) ? "Неприводимый" : "Приводимый");
                break;
            case "moduli" when args.Length == 2:
                var moduli = field.GetIrreducibleModuli();
                Console.WriteLine($"Количество   {moduli.Count}");
                Console.WriteLine(string.Join(" ", moduli.Select(m => $"{0x100 | m:X3}")));
                break;
            case "factor" when args.Length == 3:
                var factors = field.Factorize(ParsePolynomial(args[2]), token);
                Console.WriteLine(factors.Count == 0 ? "1" : string.Join(" * ", factors.Select(FormatPolynomial)));
                break;
            default:
                throw new ArgumentException("Неверная операция поля или число аргументов. Используйте --help.");
        }
    }

    private static void TransformBlock(string[] args)
    {
        if (args.Length != 6 || args[1].ToLowerInvariant() is not ("encrypt" or "decrypt"))
            throw new ArgumentException("Формат команды: block <encrypt|decrypt> <размер блока> <модуль> <ключ> <блок>.");

        var cipher = new RijndaelCipher(ParseBlockSize(args[2]), ParseModulus(args[3]));
        cipher.SetKey(ParseHex(args[4], "Ключ"));
        byte[] block = ParseHex(args[5], "Блок");
        byte[] result = args[1].Equals("decrypt", StringComparison.OrdinalIgnoreCase)
            ? cipher.DecryptBlock(block) : cipher.EncryptBlock(block);
        Console.WriteLine(Convert.ToHexString(result));
    }

    private static async Task TransformAsync(string[] args, bool file, CancellationToken token)
    {
        int mandatory = file ? 8 : 7;
        if (args.Length < mandatory || args.Length > mandatory + 2)
            throw new ArgumentException("Неверное число аргументов. Используйте --help.");

        int blockSize = ParseBlockSize(args[1]);
        byte modulus = ParseModulus(args[2]);
        var mode = ParseName<CipherMode>(args[3], "Режим шифрования");
        var padding = ParseName<PaddingMode>(args[4], "Набивка");
        byte[] key = ParseHex(args[5], "Ключ");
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

        var context = new CipherContext(() => new RijndaelCipher(blockSize, modulus), key, mode, padding, iv, extra);
        bool decrypting = args[0].StartsWith("decrypt", StringComparison.OrdinalIgnoreCase);
        if (file)
        {
            var progress = FileProgress(decrypting ? "Расшифрование" : "Шифрование");
            if (decrypting)
                await context.DecryptAsync(args[6], args[7], token, progress);
            else
                await context.EncryptAsync(args[6], args[7], token, progress);
            Console.WriteLine($"Результат сохранён в {Path.GetFullPath(args[7])}");
        }
        else
        {
            byte[] data = ParseHex(args[6], "Данные", allowEmpty: true);
            byte[] result = decrypting ? await context.DecryptAsync(data, token) : await context.EncryptAsync(data, token);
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

    private static int ParseBlockSize(string value) => value switch
    {
        "128" => 16,
        "192" => 24,
        "256" => 32,
        _ => throw new ArgumentException("Размер блока должен быть 128, 192 или 256 бит.")
    };

    private static byte ParseByte(string value)
    {
        value = StripHexPrefix(value);
        if (value.Length is < 1 or > 2 || !byte.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out byte result))
            throw new FormatException("Элемент поля должен быть шестнадцатеричным байтом от 00 до FF.");
        return result;
    }

    private static byte ParseModulus(string value)
    {
        value = StripHexPrefix(value);
        if (value.Length is < 1 or > 3 || !int.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture,
            out int result) || result > 0x1FF)
            throw new FormatException("Укажите модуль в hex, например 1B или 11B.");
        return (byte)(result & 0xFF);
    }

    private static BigInteger ParsePolynomial(string value)
    {
        if (value.Length > 2 && value.StartsWith("0b", StringComparison.OrdinalIgnoreCase))
        {
            BigInteger result = 0;
            foreach (char bit in value.AsSpan(2))
            {
                if (bit is not ('0' or '1'))
                    throw new FormatException("Двоичный полином может содержать только 0 и 1.");
                result = (result << 1) | (bit - '0');
            }
            return result;
        }

        value = StripHexPrefix(value);
        if (value.Length == 0 || !BigInteger.TryParse("0" + value, NumberStyles.AllowHexSpecifier,
            CultureInfo.InvariantCulture, out var polynomial))
            throw new FormatException("Полином должен быть представлен в hex или в двоичном виде с префиксом 0b.");
        return polynomial;
    }

    internal static string FormatPolynomial(BigInteger polynomial)
    {
        string hex = polynomial.ToString("X", CultureInfo.InvariantCulture).TrimStart('0');
        return "0x" + (hex.Length == 0 ? "0" : hex);
    }

    private static string StripHexPrefix(string value) => value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;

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
            throw new FormatException($"{label}. Введите по две шестнадцатеричные цифры на байт.");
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
        Лабораторная №3. GF(2^8) и Rijndael

        demo [файл ...]   Демонстрация с файлами из папки Files, также запускается без аргументов.
        check [файл ...]  Расширенная проверка алгоритмов, режимов и файлов.
        field add <a> <b>
        field multiply <a> <b> <модуль>
        field inverse <a> <модуль>
        field irreducible <модуль>
        field moduli
        field factor <полином>
        block <encrypt|decrypt> <биты блока> <модуль> <ключ-hex> <блок-hex>
        encrypt|decrypt <биты блока> <модуль> <режим> <набивка> <ключ-hex> <данные-hex> [IV-hex|-] [дельта]
        encrypt-file|decrypt-file <биты блока> <модуль> <режим> <набивка> <ключ-hex> <вход> <выход> [IV-hex|-] [дельта]

        Элементы   00–FF (hex), полиномы в hex или с префиксом 0b.
        Модуль     младший байт полинома или полный полином (например 1B или 11B).
        Блок       128, 192 или 256 бит. Ключ 16, 24 или 32 байта.
        Режимы     ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta.
        Набивка    Zeros, AnsiX923, Pkcs7, Iso10126.
        IV         Длина равна размеру блока. ECB без IV. Для RandomDelta укажите IV и дельту.
        Дельта     Ненулевое десятичное число, помещающееся в блок (только RandomDelta).
        Zeros      При расшифровании удаляются все конечные нулевые байты.
        Данные     Дефис вместо hex означает пустой массив.
        """);
}
