using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Lab3;

internal static class Demonstration
{
    private static readonly (int BlockSize, int KeySize, string Expected)[] ZeroVectors =
    [
        (16, 16, "66E94BD4EF8A2C3B884CFA59CA342B2E"),
        (16, 24, "AAE06992ACBF52A3E8F4A96EC9300BD7"),
        (16, 32, "DC95C078A2408989AD48A21492842087"),
        (24, 16, "A92732EB488D8BB98ECD8D95DC9C02E052F250AD369B3849"),
        (24, 24, "C6348BE20007BAC4A8BD62890C8147A2432E760E9A9F9AB8"),
        (24, 32, "17004E806FAEF168FC9CD56F98F070982075C70C8132B945"),
        (32, 16, "A693B288DF7DAE5B1757640276439230DB77C4CD7A871E24D6162E54AF434891"),
        (32, 24, "F927363EF5B3B4984A9EB9109844152EC167F08102644E3F9028070433DF9F2A"),
        (32, 32, "C6227E7740B7E53B5CB77865278EAB0726F62366D9AABAD908936123A1FC8AF3")
    ];

    private static readonly (int BlockSize, int KeySize, byte Modulus, CipherMode Mode, PaddingMode Padding)[] FileCases =
    [
        (16, 16, 0x1B, CipherMode.Ecb, PaddingMode.Zeros),
        (24, 32, 0x1D, CipherMode.Cbc, PaddingMode.AnsiX923),
        (32, 24, 0x2B, CipherMode.Pcbc, PaddingMode.Pkcs7),
        (16, 32, 0x1D, CipherMode.Cfb, PaddingMode.Iso10126),
        (24, 16, 0x2B, CipherMode.Ofb, PaddingMode.Zeros),
        (24, 24, 0x1D, CipherMode.Ctr, PaddingMode.Pkcs7),
        (32, 32, 0x2B, CipherMode.RandomDelta, PaddingMode.Iso10126)
    ];

    internal static async Task RunAsync(string[] files, CancellationToken token)
    {
        var field = new GaloisFieldService();
        int count = field.GetIrreducibleModuli().Count;
        Show($"Неприводимых полиномов степени 8   {count}", count == 30);
        byte sum = field.Add(0xA6, 0x3D);
        byte product = field.Multiply(0xA6, 0x3D, 0x2B);
        byte inverse = field.Inverse(0x7C, 0x2B);
        Show($"A6 + 3D = {sum:X2}", sum == 0x9B);
        Show($"A6 * 3D = {product:X2} (модуль 12B)", product == 0x10);
        Show($"Обратный элемент к 7C   {inverse:X2}", inverse == 0x26);
        CheckFactor(field, 0x2D9, [3, 7, 13, 13], token);
        ExpectException<ArgumentException>(() => field.Multiply(0x2A, 0x17, 0x01), "Приводимый модуль");

        Console.WriteLine("\nШифрование массива псевдослучайных байтов");
        var random = new Random(71);
        var data = new byte[211];
        random.NextBytes(data);
        data[^1] = 0x4C;

        foreach (var test in FileCases)
        {
            byte[] key = new byte[test.KeySize];
            random.NextBytes(key);
            var context = CreateContext(test.BlockSize, test.Modulus, key, test.Mode, test.Padding);
            byte[] encrypted = await context.EncryptAsync(data, token);
            byte[] restored = await context.DecryptAsync(encrypted, token);
            RequireEqual(data, restored, $"Массив {test.Mode}/{test.Padding}");
            Console.WriteLine($"{test.Mode}/{test.Padding}, блок {test.BlockSize * 8}, ключ {test.KeySize * 8}, " +
                $"модуль {0x100 | test.Modulus:X3}   {encrypted.Length} байт, совпадение да");
        }

        await ShowFilesAsync(files, exhaustive: false, token);
    }

    internal static async Task RunChecksAsync(string[] files, CancellationToken token)
    {
        byte[] moduli = CheckField(token);
        CheckRijndael(moduli, token);
        CheckModes(token);
        await CheckArraysAsync(token);
        await ShowFilesAsync(files, exhaustive: true, token);
    }

    private static byte[] CheckField(CancellationToken token)
    {
        var field = new GaloisFieldService();
        Console.WriteLine("Арифметика GF(2^8), модуль 11B");

        byte sum = field.Add(0x57, 0x83);
        byte product = field.Multiply(0x57, 0x83, 0x1B);
        byte inverse = field.Inverse(0x53, 0x1B);
        Show($"57 + 83 = {sum:X2}", sum == 0xD4);
        Show($"57 * 83 = {product:X2}", product == 0xC1);
        Show($"Обратный к 53 = {inverse:X2}", inverse == 0xCA && field.Multiply(0x53, inverse, 0x1B) == 1);
        Show("11B неприводим, 101 приводим", field.IsIrreducible(0x1B) && !field.IsIrreducible(0x01));

        byte[] moduli = field.GetIrreducibleModuli().ToArray();
        Show($"Количество неприводимых полиномов   {moduli.Length}", moduli.Length == 30);
        Console.WriteLine(string.Join(" ", moduli.Select(m => $"{0x100 | m:X3}")));
        foreach (byte modulus in moduli)
        {
            token.ThrowIfCancellationRequested();
            for (int i = 1; i < 256; i++)
            {
                byte element = (byte)i;
                Require(field.Multiply(element, field.Inverse(element, modulus), modulus) == 1,
                    $"Обратный элемент {element:X2}, модуль {0x100 | modulus:X3}");
            }
        }
        Console.WriteLine("У всех 255 ненулевых элементов каждого поля проверены обратные элементы.");

        Console.WriteLine("\nРазложение двоичных полиномов");
        CheckFactor(field, 0xFCE7, [3, 3, 7, 0xB, 0x11B], token);
        BigInteger large = BigInteger.Parse("03270000032427032427", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        BigInteger[] expected = [3, .. Enumerable.Repeat(new BigInteger(0x11B), 8), 0x11D];
        CheckFactor(field, large, expected, token);
        Show("Разложение единицы пустое", field.Factorize(1, token).Count == 0);

        ExpectException<ArgumentException>(() => field.Multiply(0x57, 0x83, 0x01), "Умножение по приводимому модулю");
        ExpectException<ArgumentException>(() => field.Inverse(0x53, 0x01), "Обратный по приводимому модулю");
        ExpectException<ArgumentException>(() => field.Inverse(0, 0x1B), "Обратный к нулю");
        ExpectException<ArgumentOutOfRangeException>(() => field.Factorize(0, token), "Разложение нулевого полинома");
        return moduli;
    }

    private static void CheckFactor(GaloisFieldService field, BigInteger polynomial, BigInteger[] expected, CancellationToken token)
    {
        var factors = field.Factorize(polynomial, token);
        BigInteger product = 1;
        foreach (var factor in factors)
            product = BinaryPolynomial.Multiply(product, factor);
        Show($"{Program.FormatPolynomial(polynomial)} = {string.Join(" * ", factors.Select(Program.FormatPolynomial))}",
            product == polynomial && factors.SequenceEqual(expected));
    }

    private static void CheckRijndael(byte[] moduli, CancellationToken token)
    {
        Console.WriteLine("\nКонтрольные блоки Rijndael");
        foreach (var vector in ZeroVectors)
        {
            token.ThrowIfCancellationRequested();
            var cipher = new RijndaelCipher(vector.BlockSize);
            cipher.SetKey(new byte[vector.KeySize]);
            byte[] plain = new byte[vector.BlockSize];
            byte[] expected = Convert.FromHexString(vector.Expected);
            byte[] encrypted = cipher.EncryptBlock(plain);
            string label = $"Блок {vector.BlockSize * 8}, ключ {vector.KeySize * 8}";
            RequireEqual(expected, encrypted, label);
            Show($"{label}   {Convert.ToHexString(encrypted)}", cipher.DecryptBlock(encrypted).SequenceEqual(plain));
        }

        byte[] aesPlain = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        string[] aesExpected = ["69C4E0D86A7B0430D8CDB78070B4C55A", "DDA97CA4864CDFE06EAF70A0EC0D7191", "8EA2B7CA516745BFEAFC49904B496089"];
        int[] keySizes = [16, 24, 32];
        var aes = new RijndaelCipher();
        for (int i = 0; i < keySizes.Length; i++)
        {
            aes.SetKey(Enumerable.Range(0, keySizes[i]).Select(value => (byte)value).ToArray());
            byte[] encrypted = aes.EncryptBlock(aesPlain);
            RequireEqual(Convert.FromHexString(aesExpected[i]), encrypted, $"AES-{keySizes[i] * 8}");
            RequireEqual(aesPlain, aes.DecryptBlock(encrypted), $"AES-{keySizes[i] * 8}, расшифрование");
        }
        Console.WriteLine("Три контрольных примера AES с ненулевым ключом пройдены.");

        byte[] wideKey = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
        foreach (var (plainHex, expectedHex) in new[]
        {
            ("3243F6A8885A308D313198A2E03707344A4093822299F31D", "B24D275489E82BB8F7375E0D5FCDB1F481757C538B65148A"),
            ("3243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C8", "7D15479076B69A46FFB3B3BEAE97AD8313F622F67FEDB487DE9F06B9ED9C8F19")
        })
        {
            byte[] plain = Convert.FromHexString(plainHex);
            byte[] expected = Convert.FromHexString(expectedHex);
            var cipher = new RijndaelCipher(plain.Length);
            cipher.SetKey(wideKey);
            var destination = Enumerable.Repeat((byte)0xA5, plain.Length + 5).ToArray();
            cipher.EncryptBlock(plain, destination);
            RequireEqual(expected, destination[..plain.Length], $"Контрольный блок {plain.Length * 8}");
            Require(destination[plain.Length..].All(value => value == 0xA5), "Лишние байты выходного буфера");
            cipher.DecryptBlock(expected, destination);
            RequireEqual(plain, destination[..plain.Length], $"Контрольное расшифрование {plain.Length * 8}");
        }
        Console.WriteLine("Два контрольных примера Rijndael с ненулевыми блоками 192 и 256 бит пройдены.");

        var random = new Random(42);
        foreach (byte modulus in moduli)
        {
            token.ThrowIfCancellationRequested();
            var tables = RijndaelTables.ForModulus(modulus);
            for (int i = 0; i < 256; i++)
                Require(tables.Inverse[tables.Forward[i]] == i, $"S-матрицы для модуля {0x100 | modulus:X3}");

            foreach (int blockSize in keySizes)
            {
                var cipher = new RijndaelCipher(blockSize, modulus);
                foreach (int keySize in keySizes)
                {
                    byte[] key = new byte[keySize];
                    random.NextBytes(key);
                    cipher.SetKey(key);
                    for (int i = 0; i < 2; i++)
                    {
                        byte[] plain = new byte[blockSize];
                        random.NextBytes(plain);
                        RequireEqual(plain, cipher.DecryptBlock(cipher.EncryptBlock(plain)),
                            $"Rijndael, блок {blockSize}, ключ {keySize}, модуль {0x100 | modulus:X3}");
                    }
                }
            }
        }
        Console.WriteLine("S-матрицы проверены. 540 блоков для всех размеров ключа и блока и 30 модулей восстановлены.");

        ExpectException<ArgumentException>(() => new RijndaelCipher(16, 0x01), "Приводимый модуль Rijndael");
        ExpectException<ArgumentOutOfRangeException>(() => new RijndaelCipher(20), "Недопустимый размер блока");
        ExpectException<ArgumentException>(() => aes.SetKey(new byte[12]), "Недопустимый размер ключа");
        ExpectException<ArgumentException>(() => aes.EncryptBlock(new byte[12]), "Недопустимая длина блока");
        ExpectException<InvalidOperationException>(() => new RijndaelCipher().EncryptBlock(new byte[16]), "Блок без ключа");
    }

    private static void CheckModes(CancellationToken token)
    {
        byte[] key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
        byte[] plain = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51");
        byte[] iv = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] counter = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");
        (CipherMode Mode, string Encrypted)[] vectors =
        [
            (CipherMode.Ecb, "3AD77BB40D7A3660A89ECAF32466EF97F5D3D58503B9699DE785895A96FDBAAF"),
            (CipherMode.Cbc, "7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2"),
            (CipherMode.Cfb, "3B3FD92EB72DAD20333449F8E83CFB4AC8A64537A0B3A93FCDE3CDAD9F1CE58B"),
            (CipherMode.Ofb, "3B3FD92EB72DAD20333449F8E83CFB4A7789508D16918F03F53C52DAC54ED825"),
            (CipherMode.Ctr, "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF")
        ];

        var cipher = new RijndaelCipher();
        cipher.SetKey(key);
        foreach (var vector in vectors)
        {
            byte[] state = vector.Mode == CipherMode.Ctr ? counter : iv;
            byte[] actual = new byte[plain.Length];
            new BlockModeTransform(cipher, vector.Mode, (byte[])state.Clone(), false).Transform(plain, actual, plain.Length, token);
            RequireEqual(Convert.FromHexString(vector.Encrypted), actual, $"Контрольный режим {vector.Mode}");
            byte[] restored = new byte[plain.Length];
            new BlockModeTransform(cipher, vector.Mode, (byte[])state.Clone(), true).Transform(actual, restored, actual.Length, token);
            RequireEqual(plain, restored, $"Контрольное расшифрование {vector.Mode}");
        }
        Console.WriteLine("Контрольные примеры пяти режимов шифрования пройдены.");

        byte[] randomDelta = new byte[plain.Length];
        new BlockModeTransform(cipher, CipherMode.RandomDelta, (byte[])counter.Clone(), false, BigInteger.One)
            .Transform(plain, randomDelta, plain.Length, token);
        RequireEqual(Convert.FromHexString(vectors[^1].Encrypted), randomDelta, "Random Delta с единичной дельтой");
        Console.WriteLine("Random Delta с дельтой 1 совпадает с CTR.");
    }

    private static async Task CheckArraysAsync(CancellationToken token)
    {
        Console.WriteLine("\nШифрование псевдослучайных последовательностей");
        var random = new Random(31);
        byte[] sample = new byte[257];
        random.NextBytes(sample);
        sample.AsSpan(^2).Clear();

        byte[] example = sample[..25];
        byte[] exampleKey = new byte[32];
        random.NextBytes(exampleKey);
        var exampleContext = CreateContext(24, 0x1D, exampleKey, CipherMode.Cbc, PaddingMode.Pkcs7);
        byte[] encryptedExample = await exampleContext.EncryptAsync(example, token);
        byte[] restoredExample = await exampleContext.DecryptAsync(encryptedExample, token);
        RequireEqual(example, restoredExample, "Псевдослучайный массив");
        Console.WriteLine($"Блок 192, ключ 256, модуль 11D, CBC/PKCS7");
        Console.WriteLine($"Исходные байты   {Convert.ToHexString(example)}");
        Console.WriteLine($"Шифротекст       {Convert.ToHexString(encryptedExample)}");
        Console.WriteLine($"Расшифровка      {Convert.ToHexString(restoredExample)}");

        foreach (byte modulus in new byte[] { 0x1B, 0x1D })
        foreach (int blockSize in new[] { 16, 24, 32 })
        foreach (int keySize in new[] { 16, 24, 32 })
        {
            token.ThrowIfCancellationRequested();
            byte[] key = new byte[keySize];
            random.NextBytes(key);
            byte[][] arrays = [[], [0], sample[..(blockSize - 1)], sample[..blockSize], sample[..(blockSize + 1)], sample];
            int passed = 0;
            foreach (CipherMode mode in Enum.GetValues<CipherMode>())
            foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
            {
                var context = CreateContext(blockSize, modulus, key, mode, padding);
                foreach (byte[] input in arrays)
                {
                    byte[] encrypted = await context.EncryptAsync(input, token);
                    byte[] restored = await context.DecryptAsync(encrypted, token);
                    byte[] expected = padding == PaddingMode.Zeros ? TrimZeros(input) : input;
                    RequireEqual(expected, restored, $"{blockSize}/{keySize}, {0x100 | modulus:X3}, {mode}/{padding}");
                    passed++;
                }
            }
            Console.WriteLine($"Блок {blockSize * 8}, ключ {keySize * 8}, модуль {0x100 | modulus:X3}   {passed} проверок пройдены.");
        }

        var deltaContext = new CipherContext(() => new RijndaelCipher(32), exampleKey, CipherMode.RandomDelta,
            PaddingMode.Pkcs7, null, (BigInteger.One << 200) + 7);
        RequireEqual(sample, await deltaContext.DecryptAsync(await deltaContext.EncryptAsync(sample, token), token),
            "Random Delta с дельтой длиннее половины блока");
        var anotherContext = new CipherContext(() => new RijndaelCipher(32), exampleKey, CipherMode.RandomDelta,
            PaddingMode.Pkcs7, deltaContext.Iv, deltaContext.Delta!.Value);
        RequireEqual(sample, await anotherContext.DecryptAsync(await deltaContext.EncryptAsync(sample, token), token),
            "Расшифрование Random Delta в отдельном контексте");
        ExpectException<ArgumentOutOfRangeException>(() => new CipherContext(() => new RijndaelCipher(), new byte[16],
            CipherMode.RandomDelta, PaddingMode.Pkcs7, new byte[16], BigInteger.Zero), "Нулевая дельта");

        var invalidPadding = CreateContext(16, 0x1B, exampleKey, CipherMode.Ecb, PaddingMode.Pkcs7);
        try
        {
            await invalidPadding.DecryptAsync(new byte[15], token);
            throw new InvalidOperationException("Шифротекст неверной длины был принят.");
        }
        catch (InvalidDataException)
        {
            Console.WriteLine("Шифротекст неверной длины отклонён.");
        }
    }

    private static CipherContext CreateContext(int blockSize, byte modulus, byte[] key, CipherMode mode, PaddingMode padding)
    {
        byte[]? iv = mode is CipherMode.Ecb or CipherMode.RandomDelta ? null : RandomNumberGenerator.GetBytes(blockSize);
        return new CipherContext(() => new RijndaelCipher(blockSize, modulus), key, mode, padding, iv);
    }

    private static async Task ShowFilesAsync(string[] suppliedFiles, bool exhaustive, CancellationToken token)
    {
        string[] userFiles = FindUserFiles(suppliedFiles);
        DirectoryInfo work = Directory.CreateTempSubdirectory("lab3-");
        try
        {
            string[] samples = await CreateSamplesAsync(work.FullName, token);
            Console.WriteLine("\nШифрование и расшифрование файлов");
            int fileIndex = 0;
            var files = samples.Select(path => (Path: path, UserFile: false))
                .Concat(userFiles.Select(path => (Path: path, UserFile: true)));
            foreach (var (file, userFile) in files)
            {
                var info = new FileInfo(file);
                var cases = exhaustive ? FileCases : [FileCases[fileIndex++ % FileCases.Length]];
                Console.WriteLine($"{info.Name} ({info.Length:N0} байт)");
                foreach (var test in cases)
                {
                    byte[] key = RandomNumberGenerator.GetBytes(test.KeySize);
                    var padding = userFile && test.Padding == PaddingMode.Zeros ? PaddingMode.Pkcs7 : test.Padding;
                    var context = CreateContext(test.BlockSize, test.Modulus, key, test.Mode, padding);
                    string encrypted = Path.Combine(work.FullName, "encrypted.bin");
                    string restored = Path.Combine(work.FullName, "restored.bin");
                    try
                    {
                        await context.EncryptAsync(file, encrypted, token, Program.FileProgress("Шифрование"));
                        await context.DecryptAsync(encrypted, restored, token, Program.FileProgress("Расшифрование"));
                        bool trimmed = await RequireFilesEqualAsync(file, restored, padding, token);
                        string result = trimmed ? "конечные нули удалены" : "совпадение да";
                        Console.WriteLine($"  {test.Mode}/{padding}, блок {test.BlockSize * 8}, ключ {test.KeySize * 8}, модуль {0x100 | test.Modulus:X3}" +
                            $"   {new FileInfo(encrypted).Length:N0} байт, {result}");
                    }
                    finally
                    {
                        File.Delete(encrypted);
                        File.Delete(restored);
                    }
                }
            }
        }
        finally
        {
            foreach (FileInfo file in work.EnumerateFiles())
                file.Delete();
            work.Delete();
        }
    }

    private static async Task<string[]> CreateSamplesAsync(string folder, CancellationToken token)
    {
        byte[] large = new byte[70_013];
        new Random(19).NextBytes(large);
        large[^1] = 0x29;
        (string Name, byte[] Data)[] samples =
        [
            ("Текст.txt", Encoding.UTF8.GetBytes("Завтра после пары напомни мне про конспект.\n")),
            ("Данные.bin", large)
        ];

        var paths = new string[samples.Length];
        for (int i = 0; i < samples.Length; i++)
        {
            paths[i] = Path.Combine(folder, samples[i].Name);
            await File.WriteAllBytesAsync(paths[i], samples[i].Data, token);
        }
        return paths;
    }

    private static string[] FindUserFiles(string[] suppliedFiles)
    {
        string folder = FindFilesDirectory();
        string[] automatic = Directory.Exists(folder)
            ? Directory.GetFiles(folder, "*", new EnumerationOptions
            {
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.Hidden | FileAttributes.System,
                IgnoreInaccessible = false
            })
            : [];
        Console.WriteLine($"Файлы из {folder}   {automatic.Length}");

        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        string[] files = automatic.Concat(suppliedFiles).Select(Path.GetFullPath).Distinct(comparer).ToArray();
        foreach (string file in files)
        {
            if (!File.Exists(file))
                throw new FileNotFoundException($"Входной файл не найден: {file}", file);
        }
        return files;
    }

    private static string FindFilesDirectory()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Lab3.csproj")))
                return Path.Combine(directory.FullName, "Files");
        }

        string current = Directory.GetCurrentDirectory();
        if (File.Exists(Path.Combine(current, "Lab3.csproj")))
            return Path.Combine(current, "Files");
        if (File.Exists(Path.Combine(current, "lab3", "Lab3.csproj")))
            return Path.Combine(current, "lab3", "Files");
        return Path.Combine(AppContext.BaseDirectory, "Files");
    }

    private static async Task<bool> RequireFilesEqualAsync(string expected, string actual, PaddingMode padding, CancellationToken token)
    {
        await using var source = File.OpenRead(expected);
        await using var result = File.OpenRead(actual);
        var left = new byte[65536];
        var right = new byte[left.Length];
        long expectedLength = source.Length;
        if (padding == PaddingMode.Zeros)
        {
            while (expectedLength > 0)
            {
                int count = (int)Math.Min(expectedLength, left.Length);
                source.Position = expectedLength - count;
                await source.ReadExactlyAsync(left.AsMemory(0, count), token);
                int last = Array.FindLastIndex(left, count - 1, count, value => value != 0);
                if (last >= 0)
                {
                    expectedLength = source.Position - count + last + 1;
                    break;
                }
                expectedLength -= count;
            }
            source.Position = 0;
        }
        Require(expectedLength == result.Length, $"Длина файла {Path.GetFileName(expected)}");
        long remaining = expectedLength;
        while (remaining > 0)
        {
            int length = (int)Math.Min(remaining, left.Length);
            await source.ReadExactlyAsync(left.AsMemory(0, length), token);
            await result.ReadExactlyAsync(right.AsMemory(0, length), token);
            Require(left.AsSpan(0, length).SequenceEqual(right.AsSpan(0, length)), $"Данные файла {Path.GetFileName(expected)}");
            remaining -= length;
        }
        return expectedLength != source.Length;
    }

    private static byte[] TrimZeros(byte[] data) => data[..(Array.FindLastIndex(data, value => value != 0) + 1)];

    private static void ExpectException<T>(Action action, string label) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            Console.WriteLine($"{label}   отклонено");
            return;
        }
        throw new InvalidOperationException($"Проверка не пройдена. {label}.");
    }

    private static void Show(string label, bool correct)
    {
        Console.WriteLine($"{label}   {(correct ? "да" : "нет")}");
        Require(correct, label);
    }

    private static void RequireEqual(byte[] expected, byte[] actual, string label) =>
        Require(expected.AsSpan().SequenceEqual(actual), label);

    private static void Require(bool correct, string label)
    {
        if (!correct)
            throw new InvalidOperationException($"Проверка не пройдена. {label}.");
    }
}
