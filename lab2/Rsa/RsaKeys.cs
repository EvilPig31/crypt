using System.Numerics;

namespace Lab2.Rsa;

public sealed record RsaPublicKey(BigInteger Modulus, BigInteger Exponent);
public sealed record RsaPrivateKey(BigInteger Modulus, BigInteger Exponent);
public sealed record RsaKeyPair(
    RsaPublicKey PublicKey, RsaPrivateKey PrivateKey,
    BigInteger P, BigInteger Q, BigInteger Phi, BigInteger Lambda);

public sealed record RsaKeyGenerationPolicy(BigInteger MinimumFermatIncrements, int MaximumAttempts);

public sealed record RsaCiphertext(long OriginalLength, int PlainBlockSize, int CipherBlockSize, byte[] Data);
