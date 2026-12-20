namespace Lab4;

public enum BitOrder
{
    MostSignificantFirst,
    LeastSignificantFirst
}

public static class BitPermutation
{
    public static byte[] Apply(byte[] value, int[] rule, BitOrder order, int firstIndex)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(rule);
        if (!Enum.IsDefined(order))
            throw new ArgumentOutOfRangeException(nameof(order), "Неизвестный порядок битов.");
        if (firstIndex is not (0 or 1))
            throw new ArgumentOutOfRangeException(nameof(firstIndex), "Начальный индекс должен быть 0 или 1.");

        long bitCount = value.LongLength * 8;
        foreach (int index in rule)
        {
            if (index < firstIndex || index - firstIndex >= bitCount)
                throw new ArgumentException($"Индекс {index} вне допустимого диапазона.", nameof(rule));
        }

        return Select(value, rule, order, firstIndex);
    }

    internal static byte[] Select(ReadOnlySpan<byte> value, ReadOnlySpan<int> rule,
        BitOrder order, int firstIndex)
    {
        var result = new byte[(int)((rule.Length + 7L) / 8)];
        bool mostSignificantFirst = order == BitOrder.MostSignificantFirst;
        for (int destination = 0; destination < rule.Length; destination++)
        {
            int source = rule[destination] - firstIndex;
            int sourceByte = source / 8;
            int destinationByte = destination / 8;
            int sourceBit = source % 8;
            int destinationBit = destination % 8;
            if (mostSignificantFirst)
            {
                sourceBit = 7 - sourceBit;
                destinationBit = 7 - destinationBit;
            }
            else
            {
                sourceByte = value.Length - 1 - sourceByte;
                destinationByte = result.Length - 1 - destinationByte;
            }

            int bit = (value[sourceByte] >> sourceBit) & 1;
            result[destinationByte] |= (byte)(bit << destinationBit);
        }
        return result;
    }
}
