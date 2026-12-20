namespace Lab2.Randomness;


public interface IRandomSource
{
    void Fill(Span<byte> destination);
}
