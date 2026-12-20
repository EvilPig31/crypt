using System.Numerics;
using System.Text;
using Lab2.NumberTheory;
using Lab2.Numerics;
using Lab2.Primality;
using Lab2.Randomness;
using Lab2.Rsa;
using Lab2.Cryptanalysis;

namespace Lab2;

internal static class Demonstration
{
    internal static void Run(INumberTheoryService numbers, IRandomSource random)
    {
        ShowArithmetic(numbers);
        ShowPrimality(numbers, random);
        ShowRsa(numbers, random);
        ShowWienerAttack(numbers, random);
    }

    private static void ShowArithmetic(INumberTheoryService numbers)
    {
        Console.WriteLine("Арифметика целых чисел");

        BigInteger a = 252, b = 105;
        var gcd = numbers.Gcd(a, b);
        Show($"Gcd({a}, {b})", gcd, "g = 21", gcd == 21);

        var binary = numbers.BinaryGcd(a, b);
        Show($"BinaryGcd({a}, {b})", binary, "совпадает с обычным НОД", binary == gcd);

        var bezout = numbers.ExtendedGcd(a, b);
        Show($"ExtendedGcd({a}, {b})", bezout, "ax + by = g",
            a * bezout.X + b * bezout.Y == gcd && bezout.Gcd == gcd);

        var lcm = numbers.Lcm(a, b);
        Show($"Lcm({a}, {b})", lcm, "gcd * lcm = |a*b|", gcd * lcm == BigInteger.Abs(a * b));

        var inverse = numbers.ModInverse(11, 37);
        Show("ModInverse(11, 37)", inverse, "11 * inverse mod 37 = 1", 11 * inverse % 37 == 1);

        var power = numbers.ModPow(7, 11, 101);
        Show("ModPow(7, 11, 101)", power, "должно быть 51", power == 51);

        var legendre = numbers.LegendreSymbol(5, 13);
        Show("LegendreSymbol(5, 13)", legendre, "должно быть -1", legendre == -1);

        var jacobi = numbers.JacobiSymbol(5, 21);
        Show("JacobiSymbol(5, 21)", jacobi, "(-1) * (-1) = 1", jacobi == 1);

        Console.WriteLine("\nФункции Эйлера и Кармайкла");
        BigInteger n = 540;
        var factors = numbers.Factorize(n);
        var product = BigInteger.One;
        foreach (var factor in factors)
            product *= BigInteger.Pow(factor.Prime, factor.Exponent);

        Show($"Factorize({n})", string.Join(" * ", factors.Select(f => $"{f.Prime}^{f.Exponent}")),
            "произведение = n", product == n);

        var phi = numbers.TotientByDefinition(n);
        Show($"TotientByDefinition({n})", phi, "должно быть 144", phi == 144);

        var phiByFactorization = numbers.TotientByFactorization(n);
        Show($"TotientByFactorization({n})", phiByFactorization, "совпадает с подсчётом", phiByFactorization == phi);

        var fourier = numbers.TotientByFourier((int)n);
        Show($"TotientByFourier({n})", fourier, "ф = 144 с допуском 1e-8",
            fourier.NearestInteger == phi && Math.Abs(fourier.Approximation - (double)phi) <= 1e-8);

        var lambda = numbers.Carmichael(n);
        Show($"Carmichael({n})", lambda, "НОК(2, 18, 4) = 36", lambda == 36);

        var cos = ElementaryRealMath.Cos(Math.PI / 4);
        Show("Cos(pi/4)", cos, "cos = sqrt(2)/2 с допуском 1e-12", Math.Abs(cos - Math.Sqrt(2) / 2) <= 1e-12);

        Console.WriteLine("\nПроверка некорректных аргументов");
        RequireInvalidArgument("ModInverse(10, 15)", "a", () => numbers.ModInverse(10, 15));
        RequireInvalidArgument("ModPow(7, -2, 101)", "exponent", () => numbers.ModPow(7, -2, 101));
        RequireInvalidArgument("ModPow(7, 11, 0)", "modulus", () => numbers.ModPow(7, 11, 0));
        RequireInvalidArgument("LegendreSymbol(1, 25)", "oddPrime", () => numbers.LegendreSymbol(1, 25));
        RequireInvalidArgument("JacobiSymbol(5, 12)", "oddModulus", () => numbers.JacobiSymbol(5, 12));
    }

    private static void ShowPrimality(INumberTheoryService numbers, IRandomSource random)
    {
        Console.WriteLine("\nТесты простоты");
        IPrimalityTest[] tests =
        [
            new FermatTest(numbers, random),
            new SolovayStrassenTest(numbers, random),
            new MillerRabinTest(numbers, random)
        ];

        foreach (var test in tests)
        {
            foreach (var (candidate, isPrime) in new[] { (173, true), (11663, false) })
            {
                var result = test.Check(candidate, 0.9999999999999999);
                string details = $"вероятно простое = {result.IsProbablyPrime}, " +
                    $"раундов = {result.Iterations}, граница ошибки = {result.CompositeAcceptanceUpperBound?.ToString() ?? "нет"}, " +
                    $"свидетель = {result.Witness?.ToString() ?? "нет"}";
                Show($"{test.GetType().Name}, n = {candidate}", details,
                    isPrime ? "число простое" : "число составное", result.IsProbablyPrime == isPrime);
            }

            RequireInvalidArgument($"{test.GetType().Name}(173, 1)", "value", () => test.Check(173, 1));
            Console.WriteLine();
        }
    }

    private static void ShowRsa(INumberTheoryService numbers, IRandomSource random)
    {
        Console.WriteLine("\nГенерация RSA: после теста Ферма кандидаты проходят Миллера–Рабина.");
        var rsa = new RsaService(RsaService.PrimalityTestKind.Fermat, 0.999999, 1024,
            numbers, random, new RsaKeyGenerationPolicy(10, 10000));
        var keys = rsa.RegenerateKeys();
        BigInteger minimumDifference = BigInteger.One << Math.Max(0, rsa.Generator.CandidateBitLength - 100);
        Show("Разность p и q", "проверена", "больше допустимого минимума",
            BigInteger.Abs(keys.P - keys.Q) > minimumDifference);
        Show("Закрытая экспонента", "проверена", "d² > n",
            keys.PrivateKey.Exponent * keys.PrivateKey.Exponent > keys.PublicKey.Modulus);
        const int representative = 123;
        var encrypted = rsa.EncryptRepresentative(representative);
        Show($"RSA(n={keys.PublicKey.Modulus}, e={keys.PublicKey.Exponent}, m={representative})", encrypted,
            $"расшифрованное число равно {representative}", rsa.DecryptRepresentative(encrypted) == representative);

        var codec = new RsaBlockCodec(numbers);
        var message = Encoding.UTF8.GetBytes("Тестирую, планирую.");
        var container = codec.Encrypt(message, keys.PublicKey);
        var restored = codec.Decrypt(container, keys.PrivateKey);
        Show("RSA", Convert.ToHexString(container.Data), Encoding.UTF8.GetString(restored),
            message.SequenceEqual(restored));
        RequireInvalidArgument("RSA, сообщение -1", "message", () => rsa.EncryptRepresentative(-1));
        RequireInvalidArgument("RSA, шифроблок n", "ciphertext", () => rsa.DecryptRepresentative(keys.PublicKey.Modulus));
        RequireInvalidArgument("RSA, исходная длина -1", "ciphertext",
            () => codec.Decrypt(container with { OriginalLength = -1 }, keys.PrivateKey));

        var newKeys = rsa.RegenerateKeys();
        Show("Повторная генерация ключей RSA", newKeys.PublicKey.Modulus, "модуль изменился",
            newKeys.PublicKey.Modulus != keys.PublicKey.Modulus);

        var encryptedAgain = rsa.EncryptRepresentative(representative);
        Show("RSA после повторной генерации ключей", encryptedAgain, $"расшифрованное число равно {representative}",
            rsa.DecryptRepresentative(encryptedAgain) == representative);
    }

    private static void ShowWienerAttack(INumberTheoryService numbers, IRandomSource random)
    {
        Console.WriteLine("\nТесты цепных дробей");
        var quotients = ContinuedFractions.Expand(43, 19);
        var convergents = ContinuedFractions.GetConvergents(quotients);
        Show("Цепная дробь 43/19", $"[{string.Join(", ", quotients)}]", 
            "корректное разложение", quotients.Count > 0);
        Show("Подходящие дроби", string.Join(", ", convergents.Select(f => $"{f.Numerator}/{f.Denominator}")),
            "последняя дробь = 43/19", 
            convergents[^1].Numerator == 43 && convergents[^1].Denominator == 19);

        Console.WriteLine("\nТесты атаки Винера");
        var vulnerableGenerator = new VulnerableRsaKeyGenerator(numbers, random);
        var pair = vulnerableGenerator.Generate(candidateBitLength: 256, maximumAttempts: 100);
        
        Show("Генерация уязвимых ключей RSA", 
            $"n бит = {pair.PublicKey.Modulus.GetBitLength()}",
            "ключи сгенерированы", pair.PublicKey.Modulus > 0);

        var result = WienerAttackService.Attack(pair.PublicKey);
        
        Console.WriteLine($"n = {pair.PublicKey.Modulus}");
        Console.WriteLine($"e = {pair.PublicKey.Exponent}");
        Show("Атака Винера", $"Успех: {result.Succeeded}", 
            "атака успешна", result.Succeeded);

        if (result.Recovered is { } r)
        {
            Show("Восстановленный d", r.D, 
                "совпадает с исходным", r.D == pair.PrivateKey.Exponent);
            Show("Восстановленное φ(n)", r.Phi, 
                "совпадает с исходным", r.Phi == pair.Phi);
            Show("Разложение n", $"p = {r.P}, q = {r.Q}", 
                "p * q = n", r.P * r.Q == pair.PublicKey.Modulus);
            Show("Рассмотрено подходящих дробей", result.TestedConvergents.Count,
                "найдено за разумное число шагов", result.TestedConvergents.Count < 1000);
        }
    }

    private static void RequireInvalidArgument(string name, string parameterName, Action operation)
    {
        try
        {
            operation();
        }
        catch (ArgumentException ex) when (ex.ParamName == parameterName)
        {
            Show(name, "ввод отклонён", "ожидается ошибка аргумента", true);
            return;
        }

        Show(name, "ввод принят", "ожидается ошибка аргумента", false);
    }

    private static void Show(string name, object result, string expectation, bool correct)
    {
        Console.WriteLine($"{name} = {result}  |  Проверка «{expectation}»   {(correct ? "да" : "нет")}");
        if (!correct)
            throw new InvalidOperationException($"Самопроверка не пройдена. {name}.");
    }
}
