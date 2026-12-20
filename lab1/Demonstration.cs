using System.Security.Cryptography;
using System.Text;

namespace Lab1;

internal static class Demonstration
{
    private static readonly (string Name, Func<IBlockCipher> Create, string Key, string Plain, string Encrypted)[] Vectors =
    [
        ("DES", static () => new DesCipher(), "133457799BBCDFF1",
            "0123456789ABCDEF", "85E813540F0AB405"),
        ("DEAL-128", static () => new DealCipher(), "000102030405060708090A0B0C0D0E0F",
            "00112233445566778899AABBCCDDEEFF", "5E48974D3D5FBF4E7B60354E056AE23D"),
        ("DEAL-192", static () => new DealCipher(), "000102030405060708090A0B0C0D0E0F1011121314151617",
            "00112233445566778899AABBCCDDEEFF", "298DEC07895324F0190E71CC1CA2D360"),
        ("DEAL-256", static () => new DealCipher(), "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "00112233445566778899AABBCCDDEEFF", "E908089FAE31835497EC7C4628110E5B"),
        ("TripleDES-128", static () => new TripleDesCipher(), "0123456789ABCDEFFEDCBA9876543210",
            "0123456789ABCDEF", "1A4D672DCA6CB335"),
        ("TripleDES-192", static () => new TripleDesCipher(), "0123456789ABCDEFFEDCBA987654321089ABCDEF01234567",
            "0123456789ABCDEF", "691747FD88B6D228")
    ];

    internal static async Task RunAsync(string[] suppliedFiles, CancellationToken token)
    {
        CheckPermutation();
        Console.WriteLine("Перестановка битов проверена для MSB и LSB, с отсчётом от 0 и от 1.");
        CheckInvalidInputs();

        await ShowArraysAsync(Vectors[0].Create, Convert.FromHexString(Vectors[0].Key),
            "DES", CipherMode.Ecb, 8, token);
        await ShowArraysAsync(Vectors[1].Create, Convert.FromHexString(Vectors[1].Key),
            "DEAL-128", CipherMode.Cbc, 16, token);

        var random = new Random(17);
        byte[] randomSequence = new byte[4099];
        random.NextBytes(randomSequence);
        randomSequence.AsSpan(^2).Clear();
        foreach (var vector in Vectors)
        {
            token.ThrowIfCancellationRequested();
            IBlockCipher cipher = vector.Create();
            byte[] key = Convert.FromHexString(vector.Key);
            byte[] plaintext = Convert.FromHexString(vector.Plain);
            byte[] ciphertext = Convert.FromHexString(vector.Encrypted);
            cipher.SetKey(key);
            RequireEqual(ciphertext, cipher.EncryptBlock(plaintext), $"{vector.Name}, контрольное шифрование");
            RequireEqual(plaintext, cipher.DecryptBlock(ciphertext), $"{vector.Name}, контрольное расшифрование");

            int trials = 0;
            foreach (CipherMode mode in Enum.GetValues<CipherMode>())
            foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
            {
                var context = CreateContext(vector.Create, key, mode, padding, cipher.BlockSize);
                byte[][] samples = [[], [0], new byte[cipher.BlockSize - 1], new byte[cipher.BlockSize],
                    new byte[cipher.BlockSize + 1], randomSequence];
                foreach (byte[] sample in samples)
                {
                    byte[] encrypted = await context.EncryptAsync(sample, token);
                    byte[] restored = await context.DecryptAsync(encrypted, token);
                    byte[] expected = padding == PaddingMode.Zeros
                        ? sample[..(Array.FindLastIndex(sample, value => value != 0) + 1)] : sample;
                    RequireEqual(expected, restored, $"{vector.Name}/{mode}/{padding}, {sample.Length} байт");
                    trials++;
                }
            }
            Console.WriteLine($"{vector.Name}   контрольный блок и {trials} проверок массивов пройдены.");
        }

        DirectoryInfo work = Directory.CreateTempSubdirectory("lab1-");
        try
        {
            string[] sources = await CreateSamplesAsync(work.FullName, token);
            string[] userFiles = FindUserFiles(suppliedFiles);
            var fileAlgorithms = new[] { Vectors[0], Vectors[1], Vectors[5] };
            Console.WriteLine("\nШифрование и расшифрование файлов");
            foreach (string file in sources.Concat(userFiles).OrderBy(path => new FileInfo(path).Length))
            {
                var info = new FileInfo(file);
                Console.WriteLine($"\n{info.Name} ({info.Length:N0} байт)");

                foreach (var vector in fileAlgorithms)
                {
                    int size = vector.Plain.Length / 2;
                    byte[] key = Convert.FromHexString(vector.Key);
                    CipherMode shownMode = size == 8 ? CipherMode.Ecb : CipherMode.Cbc;
                    foreach (CipherMode mode in Enum.GetValues<CipherMode>())
                    {
                        var context = CreateContext(vector.Create, key, mode, PaddingMode.Pkcs7, size);
                        string encrypted = Path.Combine(work.FullName, "encrypted.bin");
                        string restored = Path.Combine(work.FullName, "restored.bin");
                        string label = $"{vector.Name} / {mode.ToString().ToUpperInvariant()}";
                        try
                        {
                            await context.EncryptAsync(file, encrypted, token, Program.FileProgress($"{label}  шифрование"));
                            await context.DecryptAsync(encrypted, restored, token, Program.FileProgress($"{label}  расшифрование"));
                            await RequireFilesEqualAsync(file, restored, token);
                            if (mode == shownMode)
                                Console.WriteLine($"  {label}   шифротекст {new FileInfo(encrypted).Length:N0} байт");
                        }
                        finally
                        {
                            File.Delete(encrypted);
                            File.Delete(restored);
                        }
                    }
                    Console.WriteLine($"  {vector.Name}   исходные байты восстановлены во всех семи режимах.");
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

    private static async Task ShowArraysAsync(Func<IBlockCipher> create, byte[] key, string name,
        CipherMode mode, int blockSize, CancellationToken token)
    {
        var context = CreateContext(create, key, mode, PaddingMode.Pkcs7, blockSize);
        Console.WriteLine($"\nПсевдослучайные массивы. {name} / {mode.ToString().ToUpperInvariant()}");
        foreach (int size in new[] { blockSize - 1, blockSize, blockSize + 1 })
        {
            token.ThrowIfCancellationRequested();
            byte[] input = RandomNumberGenerator.GetBytes(size);
            byte[] encrypted = await context.EncryptAsync(input, token);
            byte[] restored = await context.DecryptAsync(encrypted, token);
            RequireEqual(input, restored, $"{name}/{mode}, {size} байт");
            Console.WriteLine($"\nИсходные байты ({size})   {Convert.ToHexString(input)}");
            Console.WriteLine($"Шифротекст               {Convert.ToHexString(encrypted)}");
            Console.WriteLine($"Расшифрованные байты     {Convert.ToHexString(restored)}");
            Console.WriteLine("Побайтовое совпадение    да");
        }
        Console.WriteLine();
    }

    private static void CheckInvalidInputs()
    {
        ExpectException<ArgumentException>(() => BitPermutation.Apply([0x80], [8], BitOrder.MostSignificantFirst, 0), "Индекс 8 для одного байта");
        ExpectException<ArgumentException>(() => BitPermutation.Apply([0x80], [0], BitOrder.MostSignificantFirst, 2), "Начальный индекс 2");
        ExpectException<ArgumentException>(() => new DesCipher().SetKey(new byte[7]), "Ключ DES длиной 7 байт");
        ExpectException<ArgumentException>(() => new DealCipher().SetKey(new byte[12]), "Ключ DEAL длиной 12 байт");
        ExpectException<ArgumentException>(() => new TripleDesCipher().SetKey(new byte[8]), "Ключ TripleDES длиной 8 байт");
        ExpectException<InvalidOperationException>(() => new DesCipher().EncryptBlock(new byte[8]), "Шифрование без ключа");
        ExpectException<ArgumentException>(() => new CipherContext(() => new DesCipher(), new byte[8],
            CipherMode.Cbc, PaddingMode.Pkcs7, new byte[7]), "IV длиной 7 байт для DES");
    }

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

    private static void CheckPermutation()
    {
        int[] reversal = Enumerable.Range(0, 16).Reverse().ToArray();
        byte[] input = [0x80, 0x06];
        byte[] expected = [0x60, 0x01];
        foreach (BitOrder order in Enum.GetValues<BitOrder>())
        {
            RequireEqual(expected, BitPermutation.Apply(input, reversal, order, 0), $"{order}, индексы с 0");
            RequireEqual(expected, BitPermutation.Apply(input, reversal.Select(i => i + 1).ToArray(), order, 1),
                $"{order}, индексы с 1");
        }
        int[] selectNeighbor = Enumerable.Range(0, 16).ToArray();
        (selectNeighbor[0], selectNeighbor[1]) = (selectNeighbor[1], selectNeighbor[0]);
        RequireEqual([0x40, 0x06], BitPermutation.Apply(input, selectNeighbor, BitOrder.MostSignificantFirst, 0),
            "Обмен двух старших битов");
        RequireEqual([0x80, 0x05], BitPermutation.Apply(input, selectNeighbor, BitOrder.LeastSignificantFirst, 0),
            "Обмен двух младших битов");
        RequireEqual([0xC0], BitPermutation.Apply(input, [0, 0, 1], BitOrder.MostSignificantFirst, 0),
            "Выбор и повтор битов");
    }

    private static CipherContext CreateContext(Func<IBlockCipher> create, byte[] key, CipherMode mode,
        PaddingMode padding, int size)
    {
        byte[]? iv = mode is CipherMode.Ecb or CipherMode.RandomDelta ? null
            : Enumerable.Range(1, size).Select(i => (byte)i).ToArray();
        return new CipherContext(create, key, mode, padding, iv);
    }

    private static async Task<string[]> CreateSamplesAsync(string folder, CancellationToken token)
    {
        (string Name, byte[] Data)[] samples =
        [
            ("Текст.txt", Encoding.UTF8.GetBytes("Лабораторная работа №1\nDES и DEAL\n")),
            ("Пример.cs", Encoding.UTF8.GetBytes("Console.WriteLine(\"DES и DEAL\");\n"))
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
            if (File.Exists(Path.Combine(directory.FullName, "Lab1.csproj")))
                return Path.Combine(directory.FullName, "Files");
        }

        string current = Directory.GetCurrentDirectory();
        if (File.Exists(Path.Combine(current, "Lab1.csproj")))
            return Path.Combine(current, "Files");
        if (File.Exists(Path.Combine(current, "lab1", "Lab1.csproj")))
            return Path.Combine(current, "lab1", "Files");
        return Path.Combine(AppContext.BaseDirectory, "Files");
    }

    private static async Task RequireFilesEqualAsync(string expected, string actual, CancellationToken token)
    {
        await using var source = File.OpenRead(expected);
        await using var result = File.OpenRead(actual);
        if (source.Length != result.Length)
            throw new InvalidOperationException($"Изменилась длина файла {Path.GetFileName(expected)}.");

        var left = new byte[65536];
        var right = new byte[left.Length];
        long remaining = source.Length;
        while (remaining > 0)
        {
            int length = (int)Math.Min(remaining, left.Length);
            await source.ReadExactlyAsync(left.AsMemory(0, length), token);
            await result.ReadExactlyAsync(right.AsMemory(0, length), token);
            if (!left.AsSpan(0, length).SequenceEqual(right.AsSpan(0, length)))
                throw new InvalidOperationException($"Изменились данные файла {Path.GetFileName(expected)}.");
            remaining -= length;
        }
    }

    private static void RequireEqual(byte[] expected, byte[] actual, string scenario)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException($"Проверка не пройдена. {scenario}.");
    }
}
