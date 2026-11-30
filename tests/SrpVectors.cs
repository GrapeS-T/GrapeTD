using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using GrapeTD.Crypto;

namespace GrapeTD.Tests;

/// <summary>
/// Independent vectors for the cloud-password SRP proof: gotd's published client proof and
/// verifier, plus a UTF-8 password vector computed by a separate implementation.
/// </summary>
public static class SrpVectors
{
    public static void Run()
    {
        CheckPublishedClientProof();
        CheckPublishedVerifier();
        CheckUtf8PasswordProof();
        CheckGeneratedProof();
        CheckParameterValidation();
        CheckInputValidation();
    }

    private static void CheckPublishedClientProof()
    {
        // gotd/td v0.165.0, crypto/srp TestSRP: password "123123", client exponent 1.
        byte[] exponent = new byte[SrpParameters.PrimeBytes];
        exponent[^1] = 1;
        var proof = Srp.ComputeProofWithExponent("123123", PublishedParameters(), exponent);

        Require(proof.SrpId == PublishedSrpId, "SRP proof did not echo srp_id.");
        Require(proof.A.AsSpan().SequenceEqual(Hex(PublishedA)), "Published SRP A vector failed.");
        Require(proof.M1.AsSpan().SequenceEqual(Hex(PublishedM1)), "Published SRP M1 vector failed.");
    }

    private static void CheckPublishedVerifier()
    {
        // gotd/td v0.165.0, crypto/srp TestSRP_NewHash: password "newPassword", salt1 extended
        // with 32 zero bytes, then v = g^x mod p must match the published 2048-bit value.
        byte[] salt1 = new byte[40];
        Hex(VerifierSalt1).CopyTo(salt1, 0);
        byte[] password = Encoding.UTF8.GetBytes("newPassword");
        byte[] x = Srp.ComputePasswordHash(password, salt1, Hex(VerifierSalt2));
        try
        {
            var p = new BigInteger(Hex(DhPrime), isUnsigned: true, isBigEndian: true);
            var verifier = BigInteger.ModPow(3, new BigInteger(x, isUnsigned: true, isBigEndian: true), p);
            Require(Fixed256(verifier).AsSpan().SequenceEqual(Hex(PublishedVerifier)),
                "Published SRP verifier vector failed.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(x);
        }
    }

    private static void CheckUtf8PasswordProof()
    {
        // Same salts and srp_B; password "pässwörd-密碼" and client exponent 0x1234567890ABCDEF.
        // A and M1 were computed by an independent implementation from the published formulas.
        byte[] exponent = new byte[SrpParameters.PrimeBytes];
        Hex("1234567890ABCDEF").CopyTo(exponent, SrpParameters.PrimeBytes - 8);
        var proof = Srp.ComputeProofWithExponent("pässwörd-密碼", PublishedParameters(), exponent);

        Require(proof.A.AsSpan().SequenceEqual(Hex(Utf8A)), "UTF-8 SRP A vector failed.");
        Require(proof.M1.AsSpan().SequenceEqual(Hex(Utf8M1)), "UTF-8 SRP M1 vector failed.");
    }

    private static void CheckGeneratedProof()
    {
        var parameters = PublishedParameters();
        var first = Srp.ComputeProof("correct horse battery staple", parameters);
        var second = Srp.ComputeProof("correct horse battery staple", parameters);

        Require(first.A.Length == SrpParameters.PrimeBytes, "Generated SRP A has an invalid size.");
        Require(first.M1.Length == 32, "Generated SRP M1 has an invalid size.");
        Require(!first.A.AsSpan().SequenceEqual(second.A), "Two SRP proofs reused the client exponent.");

        var p = new BigInteger(Hex(DhPrime), isUnsigned: true, isBigEndian: true);
        Require(IsSafe(new BigInteger(first.A, isUnsigned: true, isBigEndian: true), p),
            "Generated SRP A is outside the safe interval.");

        var empty = Srp.ComputeProof(ReadOnlySpan<char>.Empty, parameters);
        Require(empty.A.Length == SrpParameters.PrimeBytes && empty.M1.Length == 32,
            "An empty password did not produce a proof.");
    }

    private static void CheckParameterValidation()
    {
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(1, Hex(DhPrime), Hex(Salt1), Hex(Salt2), Hex(SrpB), 1),
            "SRP generator 1 was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(2, Hex(DhPrime), Hex(Salt1), Hex(Salt2), Hex(SrpB), 1),
            "SRP generator that does not match the prime was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime)[..255], Hex(Salt1), Hex(Salt2), Hex(SrpB), 1),
            "Short SRP prime was accepted.");
        byte[] evenPrime = Hex(DhPrime);
        evenPrime[^1] = 0;
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, evenPrime, Hex(Salt1), Hex(Salt2), Hex(SrpB), 1),
            "Even SRP prime was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime), Hex(Salt1), Hex(Salt2), new byte[256], 1),
            "Zero srp_B was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime), Hex(Salt1), Hex(Salt2), Hex(DhPrime), 1),
            "srp_B equal to the prime was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime), Hex(Salt1), Hex(Salt2), Hex(SrpB)[..247], 1),
            "Short srp_B was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime), new byte[257], Hex(Salt2), Hex(SrpB), 1),
            "Oversized salt1 was accepted.");
        RequireThrows<InvalidDataException>(
            () => new SrpParameters(3, Hex(DhPrime), Hex(Salt1), new byte[257], Hex(SrpB), 1),
            "Oversized salt2 was accepted.");

        byte[] serverB = Hex(SrpB);
        byte[] salt2 = Hex(Salt2);
        var parameters = new SrpParameters(3, Hex(DhPrime), Hex(Salt1), salt2, serverB, 7);
        serverB.AsSpan().Fill(0xFF);
        salt2.AsSpan().Fill(0xFF);
        Require(parameters.B.Span.SequenceEqual(Hex(SrpB)), "SrpParameters did not copy srp_B.");
        Require(parameters.Salt2.Span.SequenceEqual(Hex(Salt2)), "SrpParameters did not copy salt2.");

        byte[] shortB = Hex(SrpB)[8..];
        var padded = new SrpParameters(3, Hex(DhPrime), Hex(Salt1), Hex(Salt2), shortB, 7);
        Require(padded.B.Span[..8].SequenceEqual(new byte[8]), "srp_B was not zero-padded.");
        Require(padded.B.Span[8..].SequenceEqual(shortB), "srp_B padding changed the value.");
    }

    private static void CheckInputValidation()
    {
        var parameters = PublishedParameters();
        RequireThrows<ArgumentException>(
            () => Srp.ComputeProof(new string('a', Srp.MaxPasswordBytes + 1), parameters),
            "Oversized password was accepted.");
        RequireThrows<ArgumentException>(
            () => Srp.ComputeProofWithExponent("x", parameters, ReadOnlySpan<byte>.Empty),
            "Empty client exponent was accepted.");
        RequireThrows<ArgumentException>(
            () => Srp.ComputeProofWithExponent("x", parameters, new byte[256]),
            "Zero client exponent was accepted.");
        byte[] oversizedExponent = new byte[256];
        oversizedExponent.AsSpan().Fill(0xFF);
        RequireThrows<ArgumentException>(
            () => Srp.ComputeProofWithExponent("x", parameters, oversizedExponent),
            "Client exponent at or above the prime was accepted.");
        RequireThrows<ArgumentNullException>(
            () => Srp.ComputeProof("x", null!),
            "Null SRP parameters were accepted.");
    }

    private static SrpParameters PublishedParameters() =>
        new(3, Hex(DhPrime), Hex(Salt1), Hex(Salt2), Hex(SrpB), PublishedSrpId);

    private static bool IsSafe(BigInteger value, BigInteger p)
    {
        var bound = BigInteger.One << 1984;
        return value > bound && p - value > bound;
    }

    private static byte[] Fixed256(BigInteger value)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        Require(bytes.Length <= 256, "SRP vector value does not fit 256 bytes.");
        var result = new byte[256];
        bytes.CopyTo(result, 256 - bytes.Length);
        return result;
    }

    private static byte[] Hex(string value) =>
        Convert.FromHexString(value.Replace(" ", string.Empty).Replace("\n", string.Empty).Replace("\r", string.Empty));

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void RequireThrows<T>(Action action, string message) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        catch (Exception error)
        {
            throw new Exception($"{message} (got {error.GetType().Name})", error);
        }
        throw new Exception(message);
    }

    private const long PublishedSrpId = 123456789;

    private const string PublishedA =
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "0000000000000000000000000000000000000000000000000000000000000003";

    private const string PublishedM1 =
        "999DF906BDA2C6CBB52F503406EBA2D0D0503ACE0CC302C38F13EE5010AD4051";

    private const string PublishedVerifier = """
        186AC18DCC5790BF6BBA21BD958D375EE5481AF0029E9BD7A9C68EC926BD5196
        D81F8CD8B58EE06C8A10ADEACC7F56E819FF514825DEB15B1FADEC6AAE17A244
        CB23488D17349CD4261A8BA4DA7B9C2CE5C40014DD9E362750ACF3AC89B8B8F5
        C618F0B6A572C38FFF3A554D8818A0B8E7B6015E1836128A1E4E2D5CF9971D1D
        D048AA181D861152EAE71553962680632387B89AC1865FDED7C8C3DAA64ED38D
        C25036663FA0CF7748C52EA19C187E70A752A8053E409D4894218A429393D033
        82E41E50B7415B3B8AD092FD0790F88D894E84DCA78F47F4218937D7AA99D88C
        87C09BCB8DA890E535026623CEA6FC8B3D25DB70CB42AAA48323927D87A8FCF1
        """;

    private const string Utf8A = """
        BFA0434FBE784644E0B06DB5CA1977B36E32F645A0EB797D8767511FF575947E
        59DA6545A2101AD7F6A4D02D6047AA5F036A258CE1B4E8545BC8B8D032F6BB3D
        1C6FDFB121423E35BA5784A562DCF358EE0E8C58CB192C4950A06A338F30E65B
        7901E53B6F014CC410C81D850033C0A36CA2EB32ACFD133C1751ACFF0622C5B3
        0FB694D09A86645CC72D7A054A055C3826AB6371A320F0036EA5ED7C596BDA57
        CF1674562ECD5D3F7C55982EACA415A2DE07C876995ADFCCEA5B99A69BEDABB7
        9A5CD9B91EE9FFC4A750661DB93AE83809E4ADB0503719D8BC5F2788972D4B38
        5D3A719A32C0DB78CA0C81F6AD9A9844CE2B33E44738A36837AEDD24D0010FA1
        """;

    private const string Utf8M1 =
        "B16355AEFA2ECE57BFDCE5E70A3DA70317B31640E490BE059EECE53B05652DB8";

    private const string VerifierSalt1 = "E6C8957DDF988D48";
    private const string VerifierSalt2 = "9F6344822B096CFF87EFA426F57857B6";

    private const string Salt1 =
        "4D11FB6BEC38F9D2546BB0F61E4F1C99A1BC0DB8F0D5F35B1291B37B213123D7" +
        "ED48F3C6794D495B";

    private const string Salt2 = "A1B181AAFE88188680AE32860D60BB01";

    private const string DhPrime = """
        C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F
        48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C37
        20FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F64
        2477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4
        A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754
        FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4
        E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F
        0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B
        """;

    private const string SrpB = """
        9C52401A6A8084EC82F01C3725D3FB448BD2F0C909F9D97726EAC4B7A74172D9
        52F02466BE6734FA274D2B7429E27397F10372D66B400B80A5C5AE3F28B17BF3
        105D7A2D2A885998CDC2DEFC208AEC217AB58859A9ABC2374AD93DC285F4B3FB
        CAFF4143D7888F2425BD2FB711B25609CEB21757D935B1EF2F042173AD0CE2FE
        0E474DAC53914BD25A8A9AED4AEA8953D55CB88621DB37B871EA0D04393AC098
        7F68094CCC9DE8239251375D8FFFD263316CD528C097B7BC9FB919FBEDB76C52
        5DF3413C374EE076D97A1E6D352BB7CC80FD13651B04B32E2E48C5268150842C
        FD07CF855958B1B5EA9C36FDAD697FE3AEC8DCC6B1EFEC36874AF226204676CF
        """;
}
