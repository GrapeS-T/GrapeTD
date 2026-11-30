using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using GrapeTD.Tl;

namespace GrapeTD.Crypto;

/// <summary>
/// Performs the MTProto authorization-key handshake for one DC over unframed transport
/// callbacks. Outgoing payloads are complete unencrypted MTProto envelopes; incoming
/// payloads are complete unencrypted envelopes returned by the transport.
/// </summary>
public static class AuthHandshake
{
    private const uint ReqPqMultiId = 0xbe7e8ef1;
    private const uint ResPqId = 0x05162463;
    private const uint PqInnerDataDcId = 0xa9f55f95;
    private const uint ReqDhParamsId = 0xd712e4be;
    private const uint ServerDhParamsOkId = 0xd0e8075c;
    private const uint ServerDhInnerDataId = 0xb5890dba;
    private const uint ClientDhInnerDataId = 0x6643b654;
    private const uint SetClientDhParamsId = 0xf5045f1f;
    private const uint DhGenOkId = 0x3bcbf734;
    private const uint DhGenRetryId = 0x46dc1fb9;
    private const uint DhGenFailId = 0xa69dae02;
    private const uint VectorId = 0x1cb5c415;
    private const int AuthKeyLength = 256;

    /// <summary>
    /// Runs req_pq_multi, req_DH_params, and set_client_DH_params against a DC.
    /// </summary>
    /// <param name="dcId">
    /// Target DC identifier written to p_q_inner_data_dc. Production DCs are positive and test
    /// DCs have 10000 added; media DCs may be negative. Zero is rejected.
    /// </param>
    /// <param name="send">Sends one complete unencrypted envelope.</param>
    /// <param name="receive">Returns one complete unencrypted envelope.</param>
    /// <param name="cancellationToken">Cancels the handshake between transport operations.</param>
    public static Task<DcAuthContext> CreateAsync(
        int dcId,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> send,
        Func<CancellationToken, ValueTask<byte[]>> receive,
        CancellationToken cancellationToken) =>
        CreateCoreAsync(dcId, TrustedKeys.Select, send, receive, cancellationToken);

    /// <summary>
    /// Runs the handshake accepting only <paramref name="serverKey"/>, for example a CDN public key
    /// obtained from <c>help.getCdnConfig</c>. The server must still offer its fingerprint.
    /// </summary>
    /// <param name="dcId">
    /// Target DC identifier written to p_q_inner_data_dc. Production DCs are positive and test
    /// DCs have 10000 added; media DCs may be negative. Zero is rejected.
    /// </param>
    /// <param name="serverKey">The only RSA public key accepted for this handshake.</param>
    /// <param name="send">Sends one complete unencrypted envelope.</param>
    /// <param name="receive">Returns one complete unencrypted envelope.</param>
    /// <param name="cancellationToken">Cancels the handshake between transport operations.</param>
    public static Task<DcAuthContext> CreateAsync(
        int dcId,
        RsaPublicKey serverKey,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> send,
        Func<CancellationToken, ValueTask<byte[]>> receive,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        TrustedKeys.RsaKey pinned = serverKey.Key;
        return CreateCoreAsync(dcId, fingerprints => SelectPinned(pinned, fingerprints), send, receive, cancellationToken);
    }

    private static TrustedKeys.RsaKey? SelectPinned(TrustedKeys.RsaKey key, ReadOnlySpan<long> fingerprints)
    {
        foreach (long fingerprint in fingerprints)
        {
            if (fingerprint == key.Fingerprint)
                return key;
        }
        return null;
    }

    private delegate TrustedKeys.RsaKey? RsaKeySelector(ReadOnlySpan<long> fingerprints);

    private static async Task<DcAuthContext> CreateCoreAsync(
        int dcId,
        RsaKeySelector selectKey,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> send,
        Func<CancellationToken, ValueTask<byte[]>> receive,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(selectKey);
        ArgumentNullException.ThrowIfNull(send);
        ArgumentNullException.ThrowIfNull(receive);
        if (dcId == 0)
            throw new ArgumentOutOfRangeException(nameof(dcId), "Target DC id must be nonzero.");
        cancellationToken.ThrowIfCancellationRequested();

        var messageIds = new MessageIdSource();
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        await SendAsync(send, messageIds.Next(), EncodeReqPqMulti(nonce), cancellationToken).ConfigureAwait(false);

        var resPqFrame = await ReceivePlainAsync(receive, cancellationToken).ConfigureAwait(false);
        var resPq = ParseResPq(resPqFrame.Body);
        RequireEqual(resPq.Nonce, nonce, "resPQ nonce");

        var rsaKey = selectKey(resPq.Fingerprints)
            ?? throw new InvalidDataException("Server did not offer a trusted RSA public key.");
        var (p, q) = FactorPq(resPq.Pq);
        byte[] pBytes = ToBigEndian(p);
        byte[] qBytes = ToBigEndian(q);
        byte[] newNonce = RandomNumberGenerator.GetBytes(32);
        try
        {
            byte[] inner = EncodePqInnerData(resPq.Pq, p, q, nonce, resPq.ServerNonce, newNonce, dcId);
            byte[] encryptedInner;
            try
            {
                encryptedInner = RsaPad.Encrypt(inner, rsaKey.PublicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(inner);
            }

            byte[] reqDhParams = EncodeReqDhParams(nonce, resPq.ServerNonce, pBytes, qBytes,
                rsaKey.Fingerprint, encryptedInner);
            await SendAsync(send, messageIds.Next(), reqDhParams, cancellationToken).ConfigureAwait(false);

            var dhFrame = await ReceivePlainAsync(receive, cancellationToken).ConfigureAwait(false);
            var dhParams = ParseServerDhParamsOk(dhFrame.Body);
            RequireEqual(dhParams.Nonce, nonce, "server_DH_params_ok nonce");
            RequireEqual(dhParams.ServerNonce, resPq.ServerNonce, "server_DH_params_ok server nonce");

            byte[] decryptedAnswer = DecryptServerAnswer(dhParams.EncryptedAnswer, dhParams.ServerNonce, newNonce);
            var serverDh = ParseServerDhInner(decryptedAnswer, nonce, resPq.ServerNonce);
            long clockOffset = (long)serverDh.ServerTime - DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            DhMath.ValidateConfig(serverDh.G, serverDh.Prime);
            DhMath.ValidatePublic(serverDh.Prime, serverDh.GA);

            byte[] privateExponent = GeneratePrivateExponent(serverDh.Prime);
            byte[] gB;
            byte[] authKey;
            try
            {
                gB = DhMath.ComputePublic(serverDh.G, serverDh.Prime, privateExponent);
                authKey = DhMath.ComputeAuthKey(serverDh.Prime, serverDh.GA, privateExponent);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateExponent);
            }

            try
            {
                DhMath.ValidatePublic(serverDh.Prime, gB);

                byte[] clientInner = EncodeClientDhInnerData(nonce, resPq.ServerNonce, 0, gB);
                byte[] encryptedClientInner;
                try
                {
                    encryptedClientInner = EncryptClientDh(clientInner, resPq.ServerNonce, newNonce);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(clientInner);
                }

                byte[] setClientDhParams = EncodeSetClientDhParams(nonce, resPq.ServerNonce, encryptedClientInner);
                await SendAsync(send, messageIds.Next(), setClientDhParams, cancellationToken).ConfigureAwait(false);

                var genFrame = await ReceivePlainAsync(receive, cancellationToken).ConfigureAwait(false);
                var answer = ParseDhGenAnswer(genFrame.Body);
                RequireEqual(answer.Nonce, nonce, "set_client_DH_params nonce");
                RequireEqual(answer.ServerNonce, resPq.ServerNonce, "set_client_DH_params server nonce");

                switch (answer.Constructor)
                {
                    case DhGenOkId:
                        RequireHash(answer.Hash, ComputeNonceHash(newNonce, authKey, 1), "dh_gen_ok");
                        return new DcAuthContext(authKey, ComputeSalt(newNonce, resPq.ServerNonce), clockOffset);
                    case DhGenRetryId:
                        RequireHash(answer.Hash, ComputeNonceHash(newNonce, authKey, 2), "dh_gen_retry");
                        throw new InvalidDataException("Server requested a DH retry.");
                    case DhGenFailId:
                        RequireHash(answer.Hash, ComputeNonceHash(newNonce, authKey, 3), "dh_gen_fail");
                        throw new InvalidDataException("Server rejected the DH parameters.");
                    default:
                        throw new InvalidDataException("Unexpected set_client_DH_params answer.");
                }
            }
            catch
            {
                CryptographicOperations.ZeroMemory(authKey);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newNonce);
        }
    }

    internal static byte[] BuildPlainFrame(long messageId, ReadOnlySpan<byte> body)
    {
        if (messageId <= 0 || (messageId & 3) != 0)
            throw new ArgumentException("MTProto message id must be positive and divisible by four.", nameof(messageId));
        if (body.Length < 4 || (body.Length & 3) != 0)
            throw new ArgumentException("MTProto body must contain a constructor and be divisible by four.", nameof(body));

        var frame = new byte[20 + body.Length];
        var writer = new TlWriter(frame);
        writer.WriteInt64(0);
        writer.WriteInt64(messageId);
        writer.WriteInt32(body.Length);
        writer.WriteRaw(body);
        return frame;
    }

    internal static byte[] EncodeReqPqMulti(ReadOnlySpan<byte> nonce)
    {
        RequireLength(nonce, 16, nameof(nonce));
        var body = new byte[20];
        var writer = new TlWriter(body);
        writer.WriteUInt32(ReqPqMultiId);
        writer.WriteRaw(nonce);
        return body;
    }

    internal static byte[] EncodePqInnerData(ReadOnlySpan<byte> pq, ulong p, ulong q, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> serverNonce, ReadOnlySpan<byte> newNonce, int dcId)
    {
        if (pq.Length is 0 or > 8)
            throw new ArgumentException("pq must be 1 to 8 bytes.", nameof(pq));
        if (p < 2 || q < 2 || p == q)
            throw new ArgumentException("p and q must be distinct primes greater than one.");
        RequireLength(nonce, 16, nameof(nonce));
        RequireLength(serverNonce, 16, nameof(serverNonce));
        RequireLength(newNonce, 32, nameof(newNonce));
        if (p > q)
            (p, q) = (q, p);

        byte[] pBytes = ToBigEndian(p);
        byte[] qBytes = ToBigEndian(q);
        int size = 4 + TlWriter.SizeOfBytes(pq.Length) + TlWriter.SizeOfBytes(pBytes.Length) +
            TlWriter.SizeOfBytes(qBytes.Length) + 16 + 16 + 32 + 4;
        var body = new byte[size];
        var writer = new TlWriter(body);
        writer.WriteUInt32(PqInnerDataDcId);
        writer.WriteBytes(pq);
        writer.WriteBytes(pBytes);
        writer.WriteBytes(qBytes);
        writer.WriteRaw(nonce);
        writer.WriteRaw(serverNonce);
        writer.WriteRaw(newNonce);
        writer.WriteInt32(dcId);
        return body;
    }

    internal static byte[] EncodeReqDhParams(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> p, ReadOnlySpan<byte> q, long fingerprint, ReadOnlySpan<byte> encryptedData)
    {
        RequireLength(nonce, 16, nameof(nonce));
        RequireLength(serverNonce, 16, nameof(serverNonce));
        RequireLength(encryptedData, 256, nameof(encryptedData));
        int size = 4 + 16 + 16 + TlWriter.SizeOfBytes(p.Length) + TlWriter.SizeOfBytes(q.Length) + 8 +
            TlWriter.SizeOfBytes(encryptedData.Length);
        var body = new byte[size];
        var writer = new TlWriter(body);
        writer.WriteUInt32(ReqDhParamsId);
        writer.WriteRaw(nonce);
        writer.WriteRaw(serverNonce);
        writer.WriteBytes(p);
        writer.WriteBytes(q);
        writer.WriteInt64(fingerprint);
        writer.WriteBytes(encryptedData);
        return body;
    }

    internal static byte[] EncodeClientDhInnerData(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> serverNonce,
        long retryId, ReadOnlySpan<byte> gB)
    {
        RequireLength(nonce, 16, nameof(nonce));
        RequireLength(serverNonce, 16, nameof(serverNonce));
        RequireLength(gB, 256, nameof(gB));
        int size = 4 + 16 + 16 + 8 + TlWriter.SizeOfBytes(gB.Length);
        var body = new byte[size];
        var writer = new TlWriter(body);
        writer.WriteUInt32(ClientDhInnerDataId);
        writer.WriteRaw(nonce);
        writer.WriteRaw(serverNonce);
        writer.WriteInt64(retryId);
        writer.WriteBytes(gB);
        return body;
    }

    internal static byte[] EncodeSetClientDhParams(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> encryptedData)
    {
        RequireLength(nonce, 16, nameof(nonce));
        RequireLength(serverNonce, 16, nameof(serverNonce));
        int size = 4 + 16 + 16 + TlWriter.SizeOfBytes(encryptedData.Length);
        var body = new byte[size];
        var writer = new TlWriter(body);
        writer.WriteUInt32(SetClientDhParamsId);
        writer.WriteRaw(nonce);
        writer.WriteRaw(serverNonce);
        writer.WriteBytes(encryptedData);
        return body;
    }

    internal static ResPq ParseResPq(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        if (reader.ReadUInt32() != ResPqId)
            throw new InvalidDataException("Expected resPQ.");
        byte[] nonce = reader.ReadRaw(16).ToArray();
        byte[] serverNonce = reader.ReadRaw(16).ToArray();
        byte[] pq = reader.ReadBytes();
        if (reader.ReadUInt32() != VectorId)
            throw new InvalidDataException("resPQ has no public-key fingerprint vector.");
        int count = reader.ReadCount(8);
        if (count == 0)
            throw new InvalidDataException("resPQ has no public-key fingerprints.");
        var fingerprints = new long[count];
        for (int i = 0; i < count; ++i)
            fingerprints[i] = reader.ReadInt64();
        reader.RequireEnd();
        return new ResPq(nonce, serverNonce, pq, fingerprints);
    }

    internal static ServerDhParamsOk ParseServerDhParamsOk(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        if (reader.ReadUInt32() != ServerDhParamsOkId)
            throw new InvalidDataException("Expected server_DH_params_ok.");
        byte[] nonce = reader.ReadRaw(16).ToArray();
        byte[] serverNonce = reader.ReadRaw(16).ToArray();
        byte[] encryptedAnswer = reader.ReadBytes();
        reader.RequireEnd();
        if (encryptedAnswer.Length == 0 || (encryptedAnswer.Length & 15) != 0)
            throw new InvalidDataException("server_DH_params_ok encrypted answer is not block aligned.");
        return new ServerDhParamsOk(nonce, serverNonce, encryptedAnswer);
    }

    internal static ServerDhInner ParseServerDhInner(ReadOnlySpan<byte> decrypted, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> serverNonce)
    {
        if (decrypted.Length < 20 + 4)
            throw new InvalidDataException("server_DH_inner_data answer is too short.");
        var expectedHash = decrypted[..20];
        var reader = new TlReader(decrypted[20..]);
        if (reader.ReadUInt32() != ServerDhInnerDataId)
            throw new InvalidDataException("Expected server_DH_inner_data.");
        RequireEqual(reader.ReadRaw(16), nonce, "server_DH_inner_data nonce");
        RequireEqual(reader.ReadRaw(16), serverNonce, "server_DH_inner_data server nonce");
        int g = reader.ReadInt32();
        byte[] prime = reader.ReadBytes();
        byte[] gA = reader.ReadBytes();
        int serverTime = reader.ReadInt32();

        int padding = reader.Remaining;
        if (padding >= 16)
            throw new InvalidDataException("server_DH_inner_data has too much padding.");
        int answerLength = decrypted.Length - 20 - padding;
        Span<byte> computedHash = stackalloc byte[20];
        SHA1.HashData(decrypted.Slice(20, answerLength), computedHash);
        if (!CryptographicOperations.FixedTimeEquals(computedHash, expectedHash))
            throw new CryptographicException("server_DH_inner_data SHA1 does not match.");
        if (serverTime <= 0)
            throw new InvalidDataException("server_DH_inner_data has an invalid server time.");

        return new ServerDhInner(g, prime, gA, serverTime);
    }

    internal static DhGenAnswer ParseDhGenAnswer(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        uint constructor = reader.ReadUInt32();
        if (constructor is not (DhGenOkId or DhGenRetryId or DhGenFailId))
            throw new InvalidDataException("Expected a set_client_DH_params answer.");
        byte[] nonce = reader.ReadRaw(16).ToArray();
        byte[] serverNonce = reader.ReadRaw(16).ToArray();
        byte[] hash = reader.ReadRaw(16).ToArray();
        reader.RequireEnd();
        return new DhGenAnswer(constructor, nonce, serverNonce, hash);
    }

    internal static (byte[] Key, byte[] Iv) DeriveTmpKeyIv(ReadOnlySpan<byte> serverNonce, ReadOnlySpan<byte> newNonce)
    {
        RequireLength(serverNonce, 16, nameof(serverNonce));
        RequireLength(newNonce, 32, nameof(newNonce));

        Span<byte> buffer = stackalloc byte[64];
        Span<byte> shaNewServer = stackalloc byte[20];
        Span<byte> shaServerNew = stackalloc byte[20];
        Span<byte> shaNewNew = stackalloc byte[20];
        try
        {
            newNonce.CopyTo(buffer);
            serverNonce.CopyTo(buffer[32..]);
            SHA1.HashData(buffer[..48], shaNewServer);

            serverNonce.CopyTo(buffer);
            newNonce.CopyTo(buffer[16..]);
            SHA1.HashData(buffer[..48], shaServerNew);

            newNonce.CopyTo(buffer);
            newNonce.CopyTo(buffer[32..]);
            SHA1.HashData(buffer, shaNewNew);

            var key = new byte[32];
            var iv = new byte[32];
            shaNewServer.CopyTo(key);
            shaServerNew[..12].CopyTo(key.AsSpan(20));
            shaServerNew[12..].CopyTo(iv);
            shaNewNew.CopyTo(iv.AsSpan(8));
            newNonce[..4].CopyTo(iv.AsSpan(28));
            return (key, iv);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            CryptographicOperations.ZeroMemory(shaNewServer);
            CryptographicOperations.ZeroMemory(shaServerNew);
            CryptographicOperations.ZeroMemory(shaNewNew);
        }
    }

    internal static byte[] ComputeNonceHash(ReadOnlySpan<byte> newNonce, ReadOnlySpan<byte> authKey, byte marker)
    {
        RequireLength(newNonce, 32, nameof(newNonce));
        RequireLength(authKey, AuthKeyLength, nameof(authKey));
        if (marker is < 1 or > 3)
            throw new ArgumentOutOfRangeException(nameof(marker));

        Span<byte> authKeyHash = stackalloc byte[20];
        SHA1.HashData(authKey, authKeyHash);
        Span<byte> input = stackalloc byte[41];
        Span<byte> full = stackalloc byte[20];
        try
        {
            newNonce.CopyTo(input);
            input[32] = marker;
            authKeyHash[..8].CopyTo(input[33..]);
            SHA1.HashData(input, full);
            return full[4..].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKeyHash);
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(full);
        }
    }

    internal static long ComputeSalt(ReadOnlySpan<byte> newNonce, ReadOnlySpan<byte> serverNonce)
    {
        RequireLength(newNonce, 32, nameof(newNonce));
        RequireLength(serverNonce, 16, nameof(serverNonce));
        Span<byte> salt = stackalloc byte[8];
        for (int i = 0; i < salt.Length; ++i)
            salt[i] = (byte)(newNonce[i] ^ serverNonce[i]);
        return BinaryPrimitives.ReadInt64LittleEndian(salt);
    }

    internal static byte[] DecryptServerAnswer(ReadOnlySpan<byte> encryptedAnswer, ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> newNonce)
    {
        if (encryptedAnswer.Length == 0 || (encryptedAnswer.Length & 15) != 0)
            throw new InvalidDataException("Encrypted server_DH_inner_data is not block aligned.");
        var (key, iv) = DeriveTmpKeyIv(serverNonce, newNonce);
        byte[] decrypted = new byte[encryptedAnswer.Length];
        try
        {
            using var aes = Aes.Create();
            aes.Key = key;
            AesIge.Decrypt(aes, encryptedAnswer, decrypted, iv);
            return decrypted;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(decrypted);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(iv);
        }
    }

    internal static byte[] EncryptClientDh(ReadOnlySpan<byte> data, ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> newNonce)
    {
        int total = 20 + data.Length;
        int padding = (16 - (total & 15)) & 15;
        var encrypted = new byte[total + padding];
        try
        {
            SHA1.HashData(data, encrypted.AsSpan(0, 20));
            data.CopyTo(encrypted.AsSpan(20));
            RandomNumberGenerator.Fill(encrypted.AsSpan(total));

            var (key, iv) = DeriveTmpKeyIv(serverNonce, newNonce);
            try
            {
                using var aes = Aes.Create();
                aes.Key = key;
                AesIge.Encrypt(aes, encrypted, encrypted, iv);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(iv);
            }
            return encrypted;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(encrypted);
            throw;
        }
    }

    internal static (ulong P, ulong Q) FactorPq(ReadOnlySpan<byte> pq)
    {
        if (pq.Length is 0 or > 8)
            throw new InvalidDataException("pq must be 1 to 8 bytes.");
        ulong value = 0;
        foreach (byte b in pq)
            value = (value << 8) | b;
        if (value < 4 || value > long.MaxValue)
            throw new InvalidDataException("pq is outside the supported range.");
        if (IsPrime(value))
            throw new InvalidDataException("pq is prime.");

        ulong factor = PollardRho(value);
        ulong other = value / factor;
        if (factor < 2 || other < 2 || factor == other || !IsPrime(factor) || !IsPrime(other))
            throw new InvalidDataException("pq does not have two distinct prime factors.");
        return factor < other ? (factor, other) : (other, factor);
    }

    internal static byte[] ToBigEndian(ulong value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(buffer, value);
        int start = 0;
        while (start < 7 && buffer[start] == 0)
            ++start;
        return buffer[start..].ToArray();
    }

    private static async ValueTask<PlainFrame> ReceivePlainAsync(
        Func<CancellationToken, ValueTask<byte[]>> receive, CancellationToken cancellationToken)
    {
        byte[] frame = await receive(cancellationToken).ConfigureAwait(false);
        if (frame is null)
            throw new InvalidDataException("Transport returned no frame.");

        var reader = new TlReader(frame);
        if (reader.ReadInt64() != 0)
            throw new InvalidDataException("Handshake response is not an unencrypted MTProto envelope.");
        long messageId = reader.ReadInt64();
        int length = reader.ReadInt32();
        if (messageId <= 0)
            throw new InvalidDataException("Handshake response has an invalid message id.");
        if (length < 4 || (length & 3) != 0 || length != reader.Remaining)
            throw new InvalidDataException("Handshake response has an invalid body length.");
        return new PlainFrame(frame, 20, length);
    }

    private static ValueTask SendAsync(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> send,
        long messageId, ReadOnlySpan<byte> body, CancellationToken cancellationToken) =>
        send(BuildPlainFrame(messageId, body), cancellationToken);

    private static byte[] GeneratePrivateExponent(ReadOnlySpan<byte> prime)
    {
        var p = DhMath.Parse(prime);
        for (int attempt = 0; attempt < 8; ++attempt)
        {
            byte[] candidate = RandomNumberGenerator.GetBytes(256);
            var value = DhMath.Parse(candidate);
            if (value > BigInteger.One && value < p - BigInteger.One)
                return candidate;
            CryptographicOperations.ZeroMemory(candidate);
        }
        throw new CryptographicException("Could not generate a valid DH private exponent.");
    }

    private static void RequireEqual(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected, string label)
    {
        if (actual.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(actual, expected))
            throw new CryptographicException($"{label} mismatch.");
    }

    private static void RequireHash(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected, string label) =>
        RequireEqual(actual, expected, label);

    private static void RequireLength(ReadOnlySpan<byte> value, int length, string name)
    {
        if (value.Length != length)
            throw new ArgumentException($"{name} must be {length} bytes.", name);
    }

    private static bool IsPrime(ulong n)
    {
        if (n < 2)
            return false;
        foreach (ulong small in s_smallPrimes)
        {
            if (n == small)
                return true;
            if (n % small == 0)
                return false;
        }

        ulong d = n - 1;
        int s = 0;
        while ((d & 1) == 0)
        {
            d >>= 1;
            ++s;
        }

        foreach (ulong a in s_millerRabinBases)
        {
            if (a >= n - 1)
                continue;
            ulong x = PowMod(a, d, n);
            if (x == 1 || x == n - 1)
                continue;
            bool passed = false;
            for (int r = 1; r < s; ++r)
            {
                x = MulMod(x, x, n);
                if (x == n - 1)
                {
                    passed = true;
                    break;
                }
                if (x == 1)
                    break;
            }
            if (!passed)
                return false;
        }
        return true;
    }

    private static ulong PollardRho(ulong n)
    {
        if ((n & 1) == 0)
            return 2;
        if (n % 3 == 0)
            return 3;

        for (int attempt = 0; attempt < 16; ++attempt)
        {
            ulong c = RandomBelow(n - 1) + 1;
            ulong x = RandomBelow(n - 2) + 2;
            ulong y = x;
            ulong divisor = 1;
            for (int iteration = 0; iteration < 1_000_000 && divisor == 1; ++iteration)
            {
                x = PollardStep(x, c, n);
                y = PollardStep(PollardStep(y, c, n), c, n);
                ulong difference = x > y ? x - y : y - x;
                divisor = Gcd(difference, n);
            }
            if (divisor > 1 && divisor < n)
                return divisor;
        }
        throw new InvalidDataException("Could not factorize pq.");
    }

    private static ulong PollardStep(ulong value, ulong c, ulong modulus) =>
        (MulMod(value, value, modulus) + c) % modulus;

    private static ulong MulMod(ulong left, ulong right, ulong modulus) =>
        (ulong)((UInt128)left * right % modulus);

    private static ulong PowMod(ulong value, ulong exponent, ulong modulus)
    {
        ulong result = 1 % modulus;
        value %= modulus;
        while (exponent != 0)
        {
            if ((exponent & 1) != 0)
                result = MulMod(result, value, modulus);
            value = MulMod(value, value, modulus);
            exponent >>= 1;
        }
        return result;
    }

    private static ulong Gcd(ulong left, ulong right)
    {
        while (right != 0)
            (left, right) = (right, left % right);
        return left;
    }

    private static ulong RandomBelow(ulong bound)
    {
        Span<byte> buffer = stackalloc byte[8];
        ulong limit = ulong.MaxValue - ulong.MaxValue % bound;
        ulong value;
        do
        {
            RandomNumberGenerator.Fill(buffer);
            value = BinaryPrimitives.ReadUInt64LittleEndian(buffer);
        }
        while (value >= limit);
        return value % bound;
    }

    private static readonly ulong[] s_smallPrimes =
        [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97];

    private static readonly ulong[] s_millerRabinBases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

    private readonly record struct PlainFrame(byte[] Buffer, int Offset, int Length)
    {
        public ReadOnlySpan<byte> Body => Buffer.AsSpan(Offset, Length);
    }

    private sealed class MessageIdSource
    {
        private long _last;

        public long Next()
        {
            long ticks = DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            long seconds = ticks / TimeSpan.TicksPerSecond;
            long fraction = (ticks % TimeSpan.TicksPerSecond << 32) / TimeSpan.TicksPerSecond;
            long candidate = (seconds << 32) | Math.Max(4, fraction & ~3L);
            _last = Math.Max(_last + 4, candidate);
            return _last;
        }
    }

    internal readonly record struct ResPq(byte[] Nonce, byte[] ServerNonce, byte[] Pq, long[] Fingerprints);

    internal readonly record struct ServerDhParamsOk(byte[] Nonce, byte[] ServerNonce, byte[] EncryptedAnswer);

    internal readonly record struct ServerDhInner(int G, byte[] Prime, byte[] GA, int ServerTime);

    internal readonly record struct DhGenAnswer(uint Constructor, byte[] Nonce, byte[] ServerNonce, byte[] Hash);
}
