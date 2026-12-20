using System.Diagnostics;
using System.Numerics;

namespace Lab4;

internal static class Demonstration
{
    internal static async Task RunAsync(CancellationToken token)
    {
        CheckRoots(token);
        ShowRange(100_000, token);
        CheckKeyAgreement(token);
        Console.WriteLine("\nДиффи–Хеллман, группа MODP 14, p = 2048 бит, g = 2");
        await ProcessExchange.DemonstrateAsync(SessionCipher.Des, null, token);
        await ProcessExchange.DemonstrateAsync(SessionCipher.Rijndael, null, token);
    }

    private static void CheckRoots(CancellationToken token)
    {
        var service = new PrimitiveRootService();
        int[] examples = [2, 4, 7, 8, 14, 17, 23, 27, 50];
        Console.WriteLine("Проверка первообразных корней");
        for (int modulus = 2; modulus <= 150; modulus++)
        {
            token.ThrowIfCancellationRequested();
            int order = Enumerable.Range(1, modulus - 1).Count(i => IntegerMath.Gcd(i, modulus) == 1);
            var bruteForce = new List<BigInteger>();
            for (int candidate = 1; candidate < modulus; candidate++)
            {
                if (IntegerMath.Gcd(candidate, modulus) != 1)
                    continue;
                int power = 1;
                int exponent = 0;
                do
                {
                    power = power * candidate % modulus;
                    exponent++;
                } while (power != 1 && exponent < order);
                if (power == 1 && exponent == order)
                    bruteForce.Add(candidate);
            }
            PrimitiveRootResult actual = service.FindAll(modulus, token);
            BigInteger[] roots = actual.Roots.Order().ToArray();
            bool correct = actual.Count == bruteForce.Count && actual.Totient == order && roots.SequenceEqual(bruteForce);
            if (examples.Contains(modulus))
            {
                string values = roots.Length == 0 ? "нет" : string.Join(", ", roots);
                Console.WriteLine($"n = {modulus,-3} φ(n) = {actual.Totient,-3} корней {actual.Count,-2} | " +
                    $"{values} | совпадение с перебором {(correct ? "да" : "нет")}");
            }
            Require(correct, $"Проверка корней для n = {modulus}");
        }
        Console.WriteLine("Всего сверено 149 модулей (от 2 до 150).");
        ExpectArgumentError(() => service.FindAll(1, token), "Модуль n = 1");
        ExpectArgumentError(() => service.FindAll(-7, token), "Модуль n = -7");
    }

    internal static void ShowRange(int maximum, CancellationToken token)
    {
        var service = new PrimitiveRootService();
        Console.WriteLine($"\nПолный диапазон 2 ≤ n ≤ {maximum:N0}");
        var timer = Stopwatch.StartNew();
        RangeResult result = service.CalculateRange(maximum, token);
        if (maximum == 100_000)
            Require(result.ModuliWithRoots == 14_888 && result.RootCount == 216_437_396 && result.RootSum == 7_106_452_052_786,
                "Количество модулей и первообразных корней в полном диапазоне");
        Console.WriteLine($"Всего модулей   {result.Moduli:N0}");
        Console.WriteLine($"С корнями   {result.ModuliWithRoots:N0}. Без корней   {result.Moduli - result.ModuliWithRoots:N0}.");
        Console.WriteLine($"Найдено первообразных корней   {result.RootCount:N0}");
        Console.WriteLine($"Сумма корней   {result.RootSum:N0}. Время   {timer.Elapsed.TotalSeconds:F2} с.");
    }

    private static void CheckKeyAgreement(CancellationToken token)
    {
        Console.WriteLine("\nПроверка Диффи–Хеллмана");
        int p = 23, g = 5, a = 6, b = 15;
        BigInteger publicA = IntegerMath.ModPow(g, a, p, token);
        BigInteger publicB = IntegerMath.ModPow(g, b, p, token);
        BigInteger first = IntegerMath.ModPow(publicB, a, p, token);
        BigInteger second = IntegerMath.ModPow(publicA, b, p, token);
        Require(publicA == 8 && publicB == 19 && first == 2 && second == 2, "Контрольный пример Диффи–Хеллмана");
        Console.WriteLine($"p = {p}, g = {g}, a = {a}, b = {b} | A = {publicA}, B = {publicB} | S = {first}, совпадение да");
        Require(DiffieHellman.Modulus.GetBitLength() == 2048, "Длина стандартного модуля");
        DiffieHellman.ValidatePublic(2, token);
        ExpectArgumentError(() => DiffieHellman.ValidatePublic(1, token), "Открытое значение Y = 1");
        ExpectArgumentError(() => DiffieHellman.ValidatePublic(DiffieHellman.Modulus - 1, token), "Открытое значение Y = p - 1");
        ExpectArgumentError(() => DiffieHellman.ValidatePublic(DiffieHellman.Modulus - 2, token),
            "Открытое значение Y = p - 2");

        var alice = new DiffieHellman(token);
        var bob = new DiffieHellman(token);
        foreach (int size in new[] { 8, 16, 24, 32 })
        {
            byte[] keyA = alice.GetKey(bob.PublicKey, size, token);
            byte[] keyB = bob.GetKey(alice.PublicKey, size, token);
            try
            {
                Require(keyA.Length == size && keyA.SequenceEqual(keyB), $"Ключ длиной {size} байт");
                Console.WriteLine($"Ключ {size} байт ({size * 8} бит)   совпадение да");
            }
            finally
            {
                Array.Clear(keyA);
                Array.Clear(keyB);
            }
        }
        ExpectArgumentError(() => alice.GetKey(bob.PublicKey, 12, token), "Размер ключа = 12 байт");
    }

    private static void ExpectArgumentError(Action action, string label)
    {
        try
        {
            action();
        }
        catch (ArgumentException ex)
        {
            Console.WriteLine($"{label}   отклонено. {ex.Message}");
            return;
        }
        throw new InvalidOperationException($"Проверка не пройдена. {label}.");
    }

    private static void Require(bool correct, string label)
    {
        if (!correct)
            throw new InvalidOperationException($"Проверка не пройдена. {label}.");
    }
}
