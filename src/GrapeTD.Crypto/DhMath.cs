using System.Numerics;
using System.Security.Cryptography;

namespace GrapeTD.Crypto;

/// <summary>
/// MTProto Diffie-Hellman parameter validation and key agreement over big-endian byte strings.
/// </summary>
internal static class DhMath
{
    internal const int PrimeBytes = 256;

    private static readonly byte[] s_knownPrime = Convert.FromHexString(
        "C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48" +
        "198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD" +
        "51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE" +
        "96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A69581" +
        "1051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D" +
        "5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83E" +
        "BEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105" +
        "EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B");

    private static readonly int[] s_smallPrimes =
        [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97];

    private static readonly ulong[] s_millerRabinBases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

    /// <summary>The current production-safe 2048-bit MTProto prime, checked during code generation.</summary>
    internal static ReadOnlySpan<byte> KnownPrime => s_knownPrime;

    /// <summary>Validates g and dh_prime before using them for a Diffie-Hellman exchange.</summary>
    internal static void ValidateConfig(int g, ReadOnlySpan<byte> prime)
    {
        if (g is < 2 or > 7)
            throw new InvalidDataException("DH generator is outside the supported range 2..7.");
        if (prime.Length == 0 || prime.Length > PrimeBytes)
            throw new InvalidDataException("DH prime has an invalid size.");

        var p = Parse(prime);
        if (p.GetBitLength() != 2048)
            throw new InvalidDataException("DH prime is not 2048 bits.");
        if (!SatisfiesGeneratorCondition(g, p))
            throw new InvalidDataException("DH prime does not match the generator condition.");

        if (prime.SequenceEqual(s_knownPrime))
            return;
        if (!IsProbablePrime(p) || !IsProbablePrime((p - BigInteger.One) / 2))
            throw new InvalidDataException("DH prime is not a safe prime.");
    }

    /// <summary>Validates that a public DH value lies strictly inside the recommended interval.</summary>
    internal static void ValidatePublic(ReadOnlySpan<byte> prime, ReadOnlySpan<byte> value)
    {
        var p = Parse(prime);
        if (p.GetBitLength() != 2048)
            throw new InvalidDataException("DH prime is not 2048 bits.");
        if (value.Length == 0 || value.Length > PrimeBytes)
            throw new InvalidDataException("DH public value has an invalid size.");

        var v = Parse(value);
        var bound = BigInteger.One << (2048 - 64);
        if (v <= bound || v >= p - bound)
            throw new InvalidDataException("DH public value is outside the safe interval.");
    }

    /// <summary>Computes g^b mod p as a fixed 256-byte big-endian value.</summary>
    internal static byte[] ComputePublic(int g, ReadOnlySpan<byte> prime, ReadOnlySpan<byte> privateExponent)
    {
        var p = Parse(prime);
        var b = Parse(privateExponent);
        if (b <= BigInteger.One || b >= p - BigInteger.One)
            throw new ArgumentException("DH private exponent is out of range.", nameof(privateExponent));
        return ToFixed(BigInteger.ModPow(g, b, p), PrimeBytes);
    }

    /// <summary>Computes g_a^b mod p as a fixed 256-byte big-endian authorization key.</summary>
    internal static byte[] ComputeAuthKey(ReadOnlySpan<byte> prime, ReadOnlySpan<byte> gA, ReadOnlySpan<byte> privateExponent)
    {
        ValidatePublic(prime, gA);
        var p = Parse(prime);
        var a = Parse(gA);
        var b = Parse(privateExponent);
        if (b <= BigInteger.One || b >= p - BigInteger.One)
            throw new ArgumentException("DH private exponent is out of range.", nameof(privateExponent));
        return ToFixed(BigInteger.ModPow(a, b, p), PrimeBytes);
    }

    internal static BigInteger Parse(ReadOnlySpan<byte> value) =>
        new(value, isUnsigned: true, isBigEndian: true);

    internal static byte[] ToFixed(BigInteger value, int size)
    {
        if (value.Sign < 0)
            throw new ArgumentOutOfRangeException(nameof(value));
        if (value.IsZero)
            return new byte[size];
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length > size)
            throw new InvalidOperationException("Value does not fit the requested fixed size.");
        var result = new byte[size];
        bytes.CopyTo(result, size - bytes.Length);
        return result;
    }

    private static bool SatisfiesGeneratorCondition(int g, BigInteger p)
    {
        return g switch
        {
            2 => (int)(p % 8) == 7,
            3 => (int)(p % 3) == 2,
            4 => true,
            5 => (int)(p % 5) is 1 or 4,
            6 => (int)(p % 24) is 19 or 23,
            7 => (int)(p % 7) is 3 or 5 or 6,
            _ => false,
        };
    }

    private static bool IsProbablePrime(BigInteger n)
    {
        if (n < 2)
            return false;
        foreach (int small in s_smallPrimes)
        {
            if (n == small)
                return true;
            if (n % small == 0)
                return false;
        }

        BigInteger d = n - 1;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            ++s;
        }

        const int rounds = 24;
        for (int round = 0; round < rounds; ++round)
        {
            BigInteger a = round < s_millerRabinBases.Length
                ? s_millerRabinBases[round]
                : RandomBelow(n - 3) + 2;
            if (a >= n - 1)
                continue;

            BigInteger x = BigInteger.ModPow(a, d, n);
            if (x == BigInteger.One || x == n - 1)
                continue;

            bool probablyPrime = false;
            for (int r = 1; r < s; ++r)
            {
                x = x * x % n;
                if (x == n - 1)
                {
                    probablyPrime = true;
                    break;
                }
                if (x == BigInteger.One)
                    break;
            }
            if (!probablyPrime)
                return false;
        }
        return true;
    }

    private static BigInteger RandomBelow(BigInteger bound)
    {
        int bytes = bound.GetByteCount(isUnsigned: true);
        var buffer = new byte[bytes];
        int excessBits = bytes * 8 - (int)bound.GetBitLength();
        byte mask = (byte)(0xFF >> excessBits);
        while (true)
        {
            RandomNumberGenerator.Fill(buffer);
            buffer[0] &= mask;
            var value = new BigInteger(buffer, isUnsigned: true, isBigEndian: true);
            if (value < bound)
                return value;
        }
    }
}
