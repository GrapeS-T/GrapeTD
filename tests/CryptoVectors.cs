using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using GrapeTD.Crypto;
using GrapeTD.Tl;

namespace GrapeTD.Tests;

/// <summary>Independent cryptographic and MTProto wire vectors.</summary>
public static class CryptoVectors
{
    public static void Run()
    {
        CheckAesIge();
        CheckMessageCipher();
        CheckDhValidation();
        CheckHandshakeVectors();
        CheckRsaPad();
        CheckTrustedKey();
    }

    private static void CheckAesIge()
    {
        byte[] data = Hex(ClientDhData);
        byte[] padding = Hex(ClientDhPadding);
        byte[] plaintext = new byte[20 + data.Length + padding.Length];
        SHA1.HashData(data, plaintext.AsSpan(0, 20));
        data.CopyTo(plaintext.AsSpan(20));
        padding.CopyTo(plaintext.AsSpan(20 + data.Length));

        byte[] key = Hex(TmpAesKey);
        byte[] iv = Hex(TmpAesIv);
        byte[] expected = Hex(ClientDhCipher);

        var ciphertext = new byte[plaintext.Length];
        using (var aes = CreateAes(key))
            AesIge.Encrypt(aes, plaintext, ciphertext, iv);
        Require(ciphertext.AsSpan().SequenceEqual(expected), "AES-IGE published client_DH_inner_data vector failed.");

        var decrypted = new byte[ciphertext.Length];
        using (var aes = CreateAes(key))
            AesIge.Decrypt(aes, ciphertext, decrypted, iv);
        Require(decrypted.AsSpan().SequenceEqual(plaintext), "AES-IGE decryption did not invert encryption.");

        var inPlace = (byte[])plaintext.Clone();
        using (var aes = CreateAes(key))
            AesIge.Encrypt(aes, inPlace, inPlace, iv);
        Require(inPlace.AsSpan().SequenceEqual(expected), "AES-IGE in-place encryption failed.");
        using (var aes = CreateAes(key))
            AesIge.Decrypt(aes, inPlace, inPlace, iv);
        Require(inPlace.AsSpan().SequenceEqual(plaintext), "AES-IGE in-place decryption failed.");

        using (var aes = CreateAes(key))
            RequireThrows<ArgumentException>(() => AesIge.Encrypt(aes, plaintext.AsSpan(1), ciphertext, iv),
                "AES-IGE accepted a non-block-aligned input.");

        // Hardware path vs software reference across multiple block sizes.
        foreach (int len in new[] { 16, 32, 48, 256, 1024 })
        {
            byte[] src = new byte[len];
            for (int i = 0; i < len; i++)
                src[i] = (byte)(i * 31 + 17);
            byte[] hwEnc = new byte[len];
            byte[] swEnc = new byte[len];
            byte[] hwDec = new byte[len];
            byte[] swDec = new byte[len];

            AesIge.Encrypt(key, src, hwEnc, iv);
            using (var aes = CreateAes(key))
                AesIge.EncryptSoftware(aes, src, swEnc, iv);
            Require(hwEnc.AsSpan().SequenceEqual(swEnc), $"AES-IGE hardware encrypt diverged from software at {len} bytes.");

            AesIge.Decrypt(key, hwEnc, hwDec, iv);
            using (var aes = CreateAes(key))
                AesIge.DecryptSoftware(aes, swEnc, swDec, iv);
            Require(hwDec.AsSpan().SequenceEqual(src) && hwDec.AsSpan().SequenceEqual(swDec),
                $"AES-IGE hardware decrypt diverged from software at {len} bytes.");
        }

        // Verify portable AES-256 key schedule (used by ARM64 path) matches x86 AES-NI KeygenAssist.
        if (System.Runtime.Intrinsics.X86.Aes.IsSupported && System.Runtime.Intrinsics.X86.Sse2.IsSupported)
        {
            Span<System.Runtime.Intrinsics.Vector128<byte>> x86Rk = stackalloc System.Runtime.Intrinsics.Vector128<byte>[15];
            Span<System.Runtime.Intrinsics.Vector128<byte>> portableRk = stackalloc System.Runtime.Intrinsics.Vector128<byte>[15];
            AesIge.ExpandEncryptKeys(key, x86Rk);
            AesIge.ExpandEncryptKeysPortable(key, portableRk);
            for (int i = 0; i < 15; i++)
                Require(x86Rk[i] == portableRk[i], $"Portable AES-256 round key {i} diverged from AES-NI.");
        }
    }

    private static void CheckMessageCipher()
    {
        byte[] authKey = Hex(PublishedAuthKey);
        byte[] payload = Hex(MtprotoPayload);
        byte[] expectedPlain = Hex(MtprotoPlain);
        using var cipher = new MessageCipher(authKey);

        byte[] plain = cipher.Decrypt(payload);
        Require(plain.AsSpan().SequenceEqual(expectedPlain), "MTProto 2.0 published payload did not decrypt.");
        byte[] authKeyId = SHA1.HashData(authKey)[12..20];
        Require(payload.AsSpan(0, 8).SequenceEqual(authKeyId), "MTProto payload auth_key_id is wrong.");

        byte[] cleartext = Hex(ClientCleartext);
        byte[] encrypted = cipher.Encrypt(cleartext);
        Require(encrypted.AsSpan(0, 8).SequenceEqual(authKeyId), "Encrypted auth_key_id is wrong.");

        byte[] msgKey = encrypted.AsSpan(8, 16).ToArray();
        var (key, iv) = TestKdf(authKey, msgKey, 0);
        var recovered = new byte[encrypted.Length - 24];
        using (var aes = CreateAes(key))
            AesIge.Decrypt(aes, encrypted.AsSpan(24), recovered, iv);
        Require(recovered.AsSpan(0, cleartext.Length).SequenceEqual(cleartext), "Encrypted cleartext did not round-trip.");
        byte[] expectedMsgKey = SHA256.HashData(Concat(authKey.AsSpan(88, 32), recovered))[8..24];
        Require(msgKey.AsSpan().SequenceEqual(expectedMsgKey), "Encrypted msg_key is not the middle SHA-256 bits.");
        int padding = recovered.Length - cleartext.Length;
        Require(padding is >= 12 and <= 1024, "MTProto 2.0 padding is outside 12..1024 bytes.");
        Require((cleartext.Length + padding) % 16 == 0, "MTProto 2.0 padding is not block aligned.");

        byte[] tampered = (byte[])payload.Clone();
        tampered[^1] ^= 0xFF;
        RequireThrows<CryptographicException>(() => cipher.Decrypt(tampered), "Tampered ciphertext was accepted.");

        tampered = (byte[])payload.Clone();
        tampered[8] ^= 0x01;
        RequireThrows<CryptographicException>(() => cipher.Decrypt(tampered), "Tampered msg_key was accepted.");

        tampered = (byte[])payload.Clone();
        tampered[0] ^= 0x01;
        RequireThrows<CryptographicException>(() => cipher.Decrypt(tampered), "Foreign auth_key_id was accepted.");

        RequireThrows<InvalidDataException>(() => cipher.Decrypt(payload.AsSpan(0, payload.Length - 1)),
            "Truncated MTProto payload was accepted.");

        // Span overloads: verify bit-exact behavior and >= 70% heap allocation reduction over 1000x 256-byte messages.
        Span<byte> spanPlain = new byte[MessageCipher.GetDecryptedLength(payload.Length)];
        int decLen = cipher.Decrypt(payload, spanPlain);
        Require(decLen == expectedPlain.Length && spanPlain[..decLen].SequenceEqual(expectedPlain),
            "Span MessageCipher.Decrypt did not match published vector.");

        byte[] sampleClear = new byte[256];
        for (int i = 0; i < sampleClear.Length; i++)
            sampleClear[i] = (byte)(i * 13 + 5);
        byte[] encBuf = new byte[MessageCipher.GetEncryptedLength(sampleClear.Length)];
        byte[] decBuf = new byte[MessageCipher.GetDecryptedLength(encBuf.Length)];

        // Warmup both paths.
        _ = cipher.Encrypt(sampleClear);
        _ = cipher.Encrypt(sampleClear, encBuf);
        _ = cipher.Decrypt(payload, spanPlain);

        long allocBeforeArray = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
            _ = cipher.Encrypt(sampleClear);
        long arrayBytes = GC.GetAllocatedBytesForCurrentThread() - allocBeforeArray;

        long allocBeforeSpan = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            int written = cipher.Encrypt(sampleClear, encBuf);
            Require(written == encBuf.Length, "Span Encrypt returned unexpected length.");
        }
        long spanBytes = GC.GetAllocatedBytesForCurrentThread() - allocBeforeSpan;

        Require(arrayBytes > 0 && spanBytes <= arrayBytes * 3 / 10,
            $"Span MessageCipher.Encrypt did not reduce allocations by >= 70% (array={arrayBytes}, span={spanBytes}).");
    }

    private static void CheckDhValidation()
    {
        byte[] prime = Hex(DhPrime);
        byte[] gA = Hex(DhGA);
        byte[] gB = Hex(DhGB);
        byte[] privateExponent = Hex(DhB);
        byte[] expectedAuthKey = Hex(DhAuthKey);

        DhMath.ValidateConfig(3, prime);
        DhMath.ValidatePublic(prime, gA);
        DhMath.ValidatePublic(prime, gB);
        Require(DhMath.KnownPrime.SequenceEqual(prime), "Embedded known prime differs from the published prime.");
        Require(DhMath.ComputePublic(3, prime, privateExponent).AsSpan().SequenceEqual(gB),
            "DH public value does not match the independent vector.");
        Require(DhMath.ComputeAuthKey(prime, gA, privateExponent).AsSpan().SequenceEqual(expectedAuthKey),
            "DH authorization key does not match the independent vector.");

        RequireThrows<InvalidDataException>(() => DhMath.ValidateConfig(1, prime),
            "DH generator 1 was accepted.");
        RequireThrows<InvalidDataException>(() => DhMath.ValidateConfig(3, prime[1..]),
            "Short DH prime was accepted.");
        byte[] evenPrime = (byte[])prime.Clone();
        evenPrime[^1] = 0;
        RequireThrows<InvalidDataException>(() => DhMath.ValidateConfig(3, evenPrime),
            "Even DH prime was accepted.");

        RequireThrows<InvalidDataException>(() => DhMath.ValidatePublic(prime, new byte[256]),
            "Zero DH public value was accepted.");
        byte[] one = new byte[256];
        one[^1] = 1;
        RequireThrows<InvalidDataException>(() => DhMath.ValidatePublic(prime, one),
            "DH public value 1 was accepted.");
        byte[] pMinusOne = (byte[])prime.Clone();
        pMinusOne[^1] = 0x5A;
        RequireThrows<InvalidDataException>(() => DhMath.ValidatePublic(prime, pMinusOne),
            "DH public value p-1 was accepted.");
    }

    private static void CheckHandshakeVectors()
    {
        byte[] nonce = Hex(SampleNonce);
        byte[] serverNonce = Hex(SampleServerNonce);
        byte[] newNonce = Hex(SampleNewNonce);
        byte[] authKey = Hex(PublishedAuthKey);
        byte[] pq = Hex(SamplePq);

        Require(AuthHandshake.EncodeReqPqMulti(nonce).AsSpan().SequenceEqual(Concat(Hex("F18E7EBE"), nonce)),
            "req_pq_multi encoding is wrong.");
        Require(AuthHandshake.EncodePqInnerData(pq, 1786331737, 1880278339, nonce, serverNonce, newNonce, 2)
                .AsSpan().SequenceEqual(Hex(PqInnerData)),
            "p_q_inner_data_dc encoding is wrong.");
        Require(AuthHandshake.EncodeClientDhInnerData(nonce, serverNonce, 0, Hex(SampleGB))
                .AsSpan().SequenceEqual(Hex(ClientDhData)),
            "client_DH_inner_data encoding is wrong.");

        var (p, q) = AuthHandshake.FactorPq(pq);
        Require(p == 1786331737 && q == 1880278339, "pq factorization is wrong.");
        RequireThrows<InvalidDataException>(() => AuthHandshake.FactorPq(Hex("0000000000000007")),
            "Prime pq was accepted.");

        var resPq = AuthHandshake.ParseResPq(Hex(ResPqBody));
        Require(resPq.Nonce.AsSpan().SequenceEqual(nonce), "resPQ nonce was parsed incorrectly.");
        Require(resPq.ServerNonce.AsSpan().SequenceEqual(serverNonce), "resPQ server_nonce was parsed incorrectly.");
        Require(resPq.Pq.AsSpan().SequenceEqual(pq), "resPQ pq was parsed incorrectly.");
        long expectedFingerprint = BinaryPrimitives.ReadInt64LittleEndian(Hex("85FD64DE851D9DD0"));
        Require(resPq.Fingerprints.Length == 3 && resPq.Fingerprints[0] == expectedFingerprint,
            "resPQ fingerprints were parsed incorrectly.");
        RequireThrows<InvalidDataException>(() => AuthHandshake.ParseResPq(Concat(Hex(ResPqBody), [0])),
            "resPQ with trailing bytes was accepted.");

        var answer = AuthHandshake.ParseDhGenAnswer(Hex(DhGenOkBody));
        Require(answer.Constructor == 0x3bcbf734, "dh_gen_ok constructor was parsed incorrectly.");
        Require(answer.Nonce.AsSpan().SequenceEqual(nonce) &&
                answer.ServerNonce.AsSpan().SequenceEqual(serverNonce), "dh_gen_ok nonces were parsed incorrectly.");
        Require(answer.Hash.AsSpan().SequenceEqual(Hex("AA404B58DF404D8F363772B14CE5A56F")),
            "dh_gen_ok new_nonce_hash1 was parsed incorrectly.");

        Require(AuthHandshake.ComputeNonceHash(newNonce, authKey, 1)
                .AsSpan().SequenceEqual(Hex("AA404B58DF404D8F363772B14CE5A56F")),
            "Published new_nonce_hash1 does not match.");
        Require(AuthHandshake.ComputeSalt(newNonce, serverNonce) == 5476793676472166620L,
            "Published server salt does not match.");
        var (tmpKey, tmpIv) = AuthHandshake.DeriveTmpKeyIv(serverNonce, newNonce);
        Require(tmpKey.AsSpan().SequenceEqual(Hex(TmpAesKey)) && tmpIv.AsSpan().SequenceEqual(Hex(TmpAesIv)),
            "Published temporary AES key or IV does not match.");

        byte[] frame = AuthHandshake.BuildPlainFrame(0x6100000000000000L, Hex("BE7E8EF1"));
        Require(frame.Length == 24 && frame.AsSpan(0, 8).SequenceEqual(new byte[8]), "Plain frame header is wrong.");
        Require(BinaryPrimitives.ReadInt32LittleEndian(frame.AsSpan(16, 4)) == 4, "Plain frame length is wrong.");
        RequireThrows<ArgumentException>(() => AuthHandshake.BuildPlainFrame(0x6100000000000001L, Hex("BE7E8EF1")),
            "Message id not divisible by four was accepted.");

        byte[] serverDhAnswer = BuildServerDhInner(Hex(DhPrime), Hex(DhGA), nonce, serverNonce);
        var decrypted = new byte[20 + serverDhAnswer.Length + 7];
        SHA1.HashData(serverDhAnswer, decrypted.AsSpan(0, 20));
        serverDhAnswer.CopyTo(decrypted.AsSpan(20));
        RandomNumberGenerator.Fill(decrypted.AsSpan(20 + serverDhAnswer.Length));
        var serverDh = AuthHandshake.ParseServerDhInner(decrypted, nonce, serverNonce);
        Require(serverDh.G == 3 && serverDh.ServerTime == 1700000000 &&
                serverDh.Prime.AsSpan().SequenceEqual(Hex(DhPrime)) &&
                serverDh.GA.AsSpan().SequenceEqual(Hex(DhGA)), "server_DH_inner_data was parsed incorrectly.");
        decrypted[30] ^= 0x01;
        RequireThrows<CryptographicException>(() => AuthHandshake.ParseServerDhInner(decrypted, nonce, serverNonce),
            "server_DH_inner_data with a bad SHA1 was accepted.");
    }

    private static void CheckRsaPad()
    {
        using var rsa = RSA.Create(2048);
        RSAParameters publicKey = rsa.ExportParameters(includePrivateParameters: false);
        RSAParameters privateKey = rsa.ExportParameters(includePrivateParameters: true);
        byte[] data = new byte[100];
        for (int i = 0; i < data.Length; ++i)
            data[i] = (byte)i;

        byte[] encrypted = RsaPad.Encrypt(data, publicKey);
        Require(encrypted.Length == 256, "RSA_PAD ciphertext is not 256 bytes.");
        var cipherValue = DhMath.Parse(encrypted);
        var modulus = DhMath.Parse(publicKey.Modulus!);
        var privateExponent = DhMath.Parse(privateKey.D!);
        byte[] block = DhMath.ToFixed(BigInteger.ModPow(cipherValue, privateExponent, modulus), 256);

        byte[] encryptedHash = SHA256.HashData(block.AsSpan(32));
        var tempKey = new byte[32];
        for (int i = 0; i < tempKey.Length; ++i)
            tempKey[i] = (byte)(block[i] ^ encryptedHash[i]);

        var reversed = new byte[224];
        using (var aes = CreateAes(tempKey))
            AesIge.Decrypt(aes, block.AsSpan(32), reversed, new byte[32]);
        Array.Reverse(reversed, 0, 192);
        Require(reversed.AsSpan(0, data.Length).SequenceEqual(data), "RSA_PAD payload was not recovered.");
        byte[] expectedHash = SHA256.HashData(Concat(tempKey, reversed.AsSpan(0, 192)));
        Require(reversed.AsSpan(192, 32).SequenceEqual(expectedHash), "RSA_PAD SHA-256 does not match.");

        RequireThrows<ArgumentException>(() => RsaPad.Encrypt(new byte[145], publicKey),
            "RSA_PAD accepted more than 144 data bytes.");
    }

    private static void CheckTrustedKey()
    {
        var key = TrustedKeys.ProductionKey;
        Require(key.PublicKey.Modulus is { Length: 256 }, "Production RSA modulus is not 2048 bits.");
        Require(key.PublicKey.Exponent is { } exponent && exponent.AsSpan().SequenceEqual(Hex("010001")),
            "Production RSA exponent is not 65537.");
        long expected = BinaryPrimitives.ReadInt64LittleEndian(Hex("85FD64DE851D9DD0"));
        Require(key.Fingerprint == expected, "Production RSA fingerprint is wrong.");
        Require(TrustedKeys.ComputeFingerprint(key.PublicKey.Modulus, key.PublicKey.Exponent) == expected,
            "Computed production RSA fingerprint differs.");

        long[] offered = [0x0BC35F3509F7B7A5L, expected];
        var selected = TrustedKeys.Select(offered);
        Require(selected is not null && selected.Value.Fingerprint == expected, "Trusted key selection failed.");
        Require(TrustedKeys.Select(Array.Empty<long>()) is null, "Empty fingerprint list selected a key.");
    }

    private static byte[] BuildServerDhInner(byte[] prime, byte[] gA, byte[] nonce, byte[] serverNonce)
    {
        int size = 4 + 16 + 16 + 4 + TlWriter.SizeOfBytes(prime.Length) + TlWriter.SizeOfBytes(gA.Length) + 4;
        var answer = new byte[size];
        var writer = new TlWriter(answer);
        writer.WriteUInt32(0xb5890dba);
        writer.WriteRaw(nonce);
        writer.WriteRaw(serverNonce);
        writer.WriteInt32(3);
        writer.WriteBytes(prime);
        writer.WriteBytes(gA);
        writer.WriteInt32(1700000000);
        return answer;
    }

    private static (byte[] Key, byte[] Iv) TestKdf(byte[] authKey, byte[] msgKey, int offset)
    {
        byte[] a = SHA256.HashData(Concat(msgKey, authKey.AsSpan(offset, 36)));
        byte[] b = SHA256.HashData(Concat(authKey.AsSpan(40 + offset, 36), msgKey));
        var key = new byte[32];
        var iv = new byte[32];
        a.AsSpan(0, 8).CopyTo(key);
        b.AsSpan(8, 16).CopyTo(key.AsSpan(8));
        a.AsSpan(24, 8).CopyTo(key.AsSpan(24));
        b.AsSpan(0, 8).CopyTo(iv);
        a.AsSpan(8, 16).CopyTo(iv.AsSpan(8));
        b.AsSpan(24, 8).CopyTo(iv.AsSpan(24));
        return (key, iv);
    }

    private static Aes CreateAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        return aes;
    }

    private static byte[] Concat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        var result = new byte[first.Length + second.Length];
        first.CopyTo(result);
        second.CopyTo(result.AsSpan(first.Length));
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

    private const string ClientDhData = """
        54B6436651A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E119740000000000000000FE0001002EE7B6CC1343B2D39A1AAB034551C9912E5DEE8047C6C62FFBD42B5E1894CFCB79EFEF794135A9FAA3F32C88D5D6D19F75289A5362984AC02A53A4E49E78C07E78C35FF505BC707F7F64E9AAA4BFBD0DBB11E3CACE330048C629DB154463731A2833E11130328EDE8C1230B246D1D999A0336CAC5B32BE5780253DE10BAA6513A5A079F2B9D6A59DB7799E97915F556C89407617BE822C7F65532C8E37792442EDD83793940F5606BC1994B4964ED3458C9AD513977F217699D32368315C7BB07D99C9EE77DE069E62E4A4DFDB16F4F911AA1AEF7373A2F49185501BE684A777772BFC4BD99E38FA51014A3E059543BDCF213977FE913E8A3D881C2EB5523B04
        """;

    private const string ClientDhPadding = "A813B31F76CD0D537283454A";

    private const string TmpAesKey = "16F548177058E8D39C41CBAD4D419446BEB12EB9B8F5AD28EA824B8015F17D81";
    private const string TmpAesIv = "C4D14166C1378E35C698460047DBB6075441BE9984611C28837357EBBF8CB5BD";

    private const string ClientDhCipher = """
        136CA7E1F58C243372404792D3519F815AA6EC5E0324B2B11D89197CE5FFCDC2E53C5444A399E9C2111C143D1DFDA34932FC5F290EF51E28BE6AD31F68FB6CE9A8273EAD64262D78A5E132E5789E2620CD9C6E4C0A259E8B154FB07BA4725E9F883D2FA8EC59CAA7F683586CC35C3231B2023675C2759CB4194F6BBBC46EA47827CF2B07242357B6FC300EF086AF41D98E06C4DE2FCC41CD9216AF01D30A0DBA421D928D1D7386ECA1D18CA6772466169173425C272A22D78D9E55BEA4DB25EB9BD32D31115563AE2BFCD0374CEAEF3E42661F9059228BFCA3DF79F2E77C4AA5CBCF03963783CE0D6257399F7A4DD644BF1E57F19A9DF46172ECED9610C4F6A5A57FA4D08173732B1BA95B992B8B633A474A9D8FD18BDC673077178C5C20506FD226399C1F87D022C5C395428D92B8E4E39218EA68D3D6E010BBFFE839F8D124C5C458BCDF8FE5F25190F97C0C46C206
        """;

    private const string PublishedAuthKey = """
        8E1081A1B5CA1B399A9A9D7E08BB9A9182AB634F8C03F2A49F944E2F944A9C71EDBA61A32A70D3DADEB33752AE515B16B2D8E75039C40EBE18136775C3727372A8DF486606D671FD63842DF0A44ACC31E68B7B1EC6A731A1DC5C748F0CB46AC00FDE363F0520B51D9B59EAE519EA511A8E8591FC7010DF0B07CDBAB04013DD85172CB54555DC5C982EA0A5DCF4411E798D338B823161FD8C93100B7A426186B4C16F9113521081C8D2075872F4A0CF238034843DC01F2C26828721A2E2FFD93A9B0142B8DF6355C43D9AEF5B448F1CC0D84E0E72A7FF494D4CC3B1650050DDEC5DC321ADA68E420F45098280CEAB58A1CBFAA60FFF3218E56B4741143AC5A6F0
        """;

    private const string MtprotoPayload = """
        1107FDAD56DF30164BCE50115CA52FF9784530825699C07F05B8125E367D57F76F769D190E077832CAAFFC5C81DE94012F62681F0383D7D3729F6345AB9907D6D0BCA0022264C3FDDFE82685AA2E3B558169DCB915725111A511D83EBD81D02221763030D3A32B0E8F53200302ADD55B2F8A7D3C39E9500E85E2ED7ACE38DBCA9BAD4845D55D3F1449B7CFDC731D07A39B967DF46CF869CF
        """;

    private const string MtprotoPlain = """
        8877665544332211EFCDAB8967452301010000000000006101000000500000006324160551A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974082E9CDB98C80CDA4B00000015C4B51C0300000085FD64DE851D9DD0A5B7F709355FC30B216BE86C022BB4C3000102030405060708090A0B0C0D0E0F
        """;

    private const string ClientCleartext = "8877665544332211EFCDAB896745230101000000000000610200000004000000BE7E8EF151A1143FC7A3666BE4BE54D6890A02DC";

    private const string DhPrime = """
        C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B
        """;

    private const string DhB = """
        523D9A8511B1F83066749C65EDB752BCF6BB92D862DA2FB08881CEF5555C5077A6CCFB15CE6F543629B5E3EC8C654909EF6FEC536A274248EF41B91C233EF753A61DDEEE1E4B088C4C4B97D5339C1B453B3721BD5F7AA009022B582B8F98655CDE1B95C40E8C12F70D2447747902C9457B654E6C05B3ADCC7D5978401577720B4881D88F933413C8F09AD024AF99682DF612EBC5A883D1F412A9E7C98996EC1FD1E530B4D96007BA3E8DEDA40B02CE99C98CF612797895F0AAD55515E23A73D5225332F22FC270C48FA2EAD3BD379EEDB2A4688EAFC0F6242F93F91B75501E20BB45F178258A9F13E3EF9095A8D6EEA813D8AE5BE4F94E2DB2A72C6B84E9BA5A
        """;

    private const string DhGA = """
        C335920B332706D2AC596A4ED9AF489681ABA9D435DAAE8B7C62B7BAB68D5EB5EF14ABEB2815CEA5335AC5573CD22E5FA06DA327733821BAF7428C5C4C9E2E8DC335920B332706D1AC596A4ED9AF489681ABA9D435DAAE8B7C62B7BAB68D5EB5EF14ABEB2815CEA5335AC5573CD22E5FA06DA327733821BAF7428C5C4C9E2E8DC335920B332706D1AC596A4ED9AF489681ABA9D435DAAE8B7C62B7BAB68D5EB5EF14ABEB2815CEA5335AC5573CD22E5FA06DA327733821BAF7428C5C4C9E2E8DC335920B332706D1AC596A4ED9AF489681ABA9D435DAAE8B7C62B7BAB68D5EB5EF14ABEB2815CEA5335AC5573CD22E5FA06DA327733821BAF7428C5C4C9E2E8D
        """;

    private const string DhGB = """
        B669B731B3D1FAEB29BE3545ABE8211870B4DC8093F56C9FC58A0897D5EEA6299404DEBDAC76113625E2D7BC652C27DF92E3BC7BB5C5736D375948DB0CF038B5ED4D44BE0D45AA4EB769897E710D2CDA0798CABAED00A17569847FEDB9F05C686577F864CD6C44F684A5CF8014FE9B96D3BA4A37DD199F1229EAB1FE8BBCBEC4C7FF3C83D6C68C069BADF055636B01BE75723653942573472909A6940829853F79CD3CDE5AE9D5F4C9C2790B64559B67CB776AD3794A7BE11D10E424FBBAD3EBD0562636A7545E6BFF9D1265CB41EEA9D955E592212DAAC50797F0FDA4A3CC253EE8D9C09E5B280B511B4DE532F6A517C9681FD2DF9E5AEFA2105F8EB1E438F3
        """;

    private const string DhAuthKey = """
        4964ABFDAFD817FC93E82DB96876F2B5ED684A271F6689B162A6BAD40869D50DC74157C5FF98040C3E5631493950949FE5E54FAAC037A0C0AC0A428D3560F78E8390B0DB223AC770D56DFA182741A6CBDA7F13FB048F2560BF8CE513BA8322C46065BBACB153D0B8624740CEA0E0C43020300106D37486ED24B4FB12B1926C45DE4AEE9BF5628E8DDA84066C9849D3AEBCF5D029E8622C9FEA1C1EA8F24D4B47671A685033B5FCEFB07AA2F45CD1016A9BF96C8E3E65FFADE4F85A17E29C4E28A86F82BDD04DF0284DF1CF3A65B3B607E3C303B4E9C909ABF6C9CBA22194AA948969AC97B996F8DA668154C9F3D075A96CF6032EBD90E5655B2AD2355F172826
        """;

    private const string SampleNonce = "51A1143FC7A3666BE4BE54D6890A02DC";
    private const string SampleServerNonce = "63248F6748214EAB8A2F4CC876E11974";
    private const string SampleNewNonce = "BF8CB5BD9C5B4FE7CF24D64D281F89311576D53C0DA65A83267E57315414C9A6";
    private const string SamplePq = "2E9CDB98C80CDA4B";

    private const string SampleGB = """
        2EE7B6CC1343B2D39A1AAB034551C9912E5DEE8047C6C62FFBD42B5E1894CFCB79EFEF794135A9FAA3F32C88D5D6D19F75289A5362984AC02A53A4E49E78C07E78C35FF505BC707F7F64E9AAA4BFBD0DBB11E3CACE330048C629DB154463731A2833E11130328EDE8C1230B246D1D999A0336CAC5B32BE5780253DE10BAA6513A5A079F2B9D6A59DB7799E97915F556C89407617BE822C7F65532C8E37792442EDD83793940F5606BC1994B4964ED3458C9AD513977F217699D32368315C7BB07D99C9EE77DE069E62E4A4DFDB16F4F911AA1AEF7373A2F49185501BE684A777772BFC4BD99E38FA51014A3E059543BDCF213977FE913E8A3D881C2EB5523B04
        """;

    private const string PqInnerData = """
        955FF5A9082E9CDB98C80CDA4B000000046A794259000000047012C54300000051A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974BF8CB5BD9C5B4FE7CF24D64D281F89311576D53C0DA65A83267E57315414C9A602000000
        """;

    private const string ResPqBody = """
        6324160551A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974082E9CDB98C80CDA4B00000015C4B51C0300000085FD64DE851D9DD0A5B7F709355FC30B216BE86C022BB4C3
        """;

    private const string DhGenOkBody = """
        34F7CB3B51A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974AA404B58DF404D8F363772B14CE5A56F
        """;
}
