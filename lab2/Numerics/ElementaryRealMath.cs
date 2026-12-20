namespace Lab2.Numerics;

public static class ElementaryRealMath
{

    const double Pi = 3.141592653589793;
    public static double Cos(double radians)
    {
        if (!double.IsFinite(radians))
            throw new ArgumentOutOfRangeException(nameof(radians), "Угол должен быть конечным числом.");

        radians %= 2 * Pi;

        if (radians > Pi)
            radians -= 2 * Pi;
        else if (radians < -Pi)
            radians += 2 * Pi;

        double term = 1.0;
        double res = 1.0;


        for (int j = 1; j < 100; j++)
        {
            term *= -radians * radians / (2 * j * (2 * j - 1));
            res += term;
        }
        return res;
    }
}
