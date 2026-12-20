using System.Numerics;
using System.Security.Cryptography;

namespace Lab4;

internal enum SessionCipher
{
    Des,
    Rijndael
}

public sealed class DiffieHellman
{
    private static readonly byte[] PrimeBytes = Convert.FromHexString(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF");

    internal static readonly BigInteger Modulus = new(PrimeBytes, isUnsigned: true, isBigEndian: true);
    private static readonly BigInteger SubgroupOrder = (Modulus - 1) / 2;
    private readonly BigInteger privateExponent;

    public BigInteger PublicKey { get; }

    public DiffieHellman(CancellationToken token = default)
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        privateExponent = new BigInteger(bytes, isUnsigned: true) + 2;
        Array.Clear(bytes);
        PublicKey = IntegerMath.ModPow(2, privateExponent, Modulus, token);
    }

    public byte[] GetKey(BigInteger peerPublicKey, int size, CancellationToken token = default)
    {
        if (size is not (8 or 16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(size), "Допустимая длина ключа составляет 8, 16, 24 или 32 байта.");
        ValidatePublic(peerPublicKey, token);
        BigInteger shared = IntegerMath.ModPow(peerPublicKey, privateExponent, Modulus, token);
        byte[] sharedBytes = shared.ToByteArray(isUnsigned: true);
        byte[] key = new byte[size];
        sharedBytes.AsSpan(0, Math.Min(size, sharedBytes.Length)).CopyTo(key);
        Array.Clear(sharedBytes);
        return key;
    }

    internal static void ValidatePublic(BigInteger value, CancellationToken token)
    {
        if (value <= 1 || value >= Modulus - 1)
            throw new ArgumentOutOfRangeException(nameof(value), "Открытое значение должно принадлежать диапазону от 2 до p-2.");
        if (IntegerMath.ModPow(value, SubgroupOrder, Modulus, token) != 1)
            throw new ArgumentException("Открытое значение не принадлежит заданной подгруппе.", nameof(value));
    }

}
